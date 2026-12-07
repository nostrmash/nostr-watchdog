//! What happens after the concurrency gate: relay reads and publications a
//! command asked for, each recorded in its own gated step.

use super::*;

impl MarmotSender {
    /// Runs the command inside the gate, then performs the relay work its
    /// result asks for and returns the projected response.
    pub(super) async fn process_command(&self, project: &str, storage_key: [u8; 32], command: Command, legacy_fixture: bool) -> Result<Response> {
        let sql = self.sql.clone();
        let allow_loopback = self.allow_loopback;
        let project = project.to_owned();
        let project_for_gate = project.clone();
        let operation = command.operation_id.clone().or_else(|| command.operation_id_camel.clone());
        let inspection = command.op == "inspect_operation";
        let gate = self
            .state
            .block_concurrency_while(async move {
                Ok(execute(&sql, storage_key, allow_loopback, &project_for_gate, command).await)
            })
            .await?;
        let gate = match gate {
            Ok(gate) => gate,
            Err(error) if legacy_fixture => return Response::error(sanitize(&error.detail), 400),
            Err(error) => return failure_response(&project, operation.as_deref(), 400, error.classified()),
        };
        if gate.hide {
            return Response::error("crash_injected:after_store", 500);
        }
        if inspection {
            return Response::from_json(&gate.response);
        }
        if let Some(pull) = gate.pull {
            if pull.purpose == "sync" {
                return self.sync_pulled(storage_key, &project, pull).await;
            }
            let events = self.fetch_all(&pull).await;
            if pull.purpose == "establish" {
                return self.establish_pulled(storage_key, &project, pull, events).await;
            }
            return Response::error("pull purpose is not recognized", 400);
        }
        let mut response = gate.response;
        if response.get("welcomes").and_then(|value| value.as_array()).is_some()
            && response.get("publicationRelays").and_then(|value| value.as_array()).is_some_and(|items| !items.is_empty())
        {
            self.publish_welcomes(storage_key, &project, &mut response).await?;
        }
        if let Some(publish) = gate.publish {
            self.publish_prepared(storage_key, &project, publish, &mut response).await?;
        }
        if gate.follow_push && response["messagePhase"] == "relay_accepted" {
            if let Some(operation_id) = response["operationId"].as_str().map(str::to_string) {
                self.publish_push(storage_key, &project, &operation_id, &mut response).await?;
            }
        }
        self.respond(storage_key, &project, response).await
    }

    /// Overlays the stored projection on the response and serializes it.
    async fn respond(&self, storage_key: [u8; 32], project: &str, response: Value) -> Result<Response> {
        let response = apply_projection(
            &self.state,
            &self.sql,
            storage_key,
            project,
            self.allow_loopback,
            response,
        )
        .await?;
        Response::from_json(&response)
    }

    /// Reads every filter of a pull. A relay set that cannot be read
    /// contributes nothing.
    async fn fetch_all(&self, pull: &Pull) -> Vec<Value> {
        let mut events = Vec::new();
        for filter in &pull.filters {
            if let Ok(found) = relay::fetch_events(&pull.relays, filter.clone(), self.allow_loopback).await {
                events.extend(found);
            }
        }
        events
    }

    /// Reads each sync stream and ingests its page in a gated step.
    async fn sync_pulled(&self, storage_key: [u8; 32], project: &str, pull: Pull) -> Result<Response> {
        let mut pages = Vec::new();
        let mut chats = Vec::new();
        for (index, filter) in pull.filters.iter().enumerate() {
            let Ok(found) = relay::fetch_events(&pull.relays, filter.clone(), self.allow_loopback).await else {
                continue;
            };
            let stream = pull
                .streams
                .get(index)
                .cloned()
                .unwrap_or_else(|| format!("sync-{index}"));
            let sql = self.sql.clone();
            let project_for_sync = project.to_owned();
            let ingested = self
                .state
                .block_concurrency_while(async move {
                    Ok(ingest_pulled(
                        &sql,
                        storage_key,
                        &project_for_sync,
                        found,
                        &stream,
                    )
                    .await)
                })
                .await?;
            let ingested = ingested.map_err(|error| Error::RustError(sanitize(&error)))?;
            if let Some(found) = ingested.get("chats").and_then(|value| value.as_array()) {
                chats.extend(found.clone());
            }
            pages.push(ingested);
        }
        Response::from_json(&json!({
            "ok": !pages.is_empty() && pages.iter().all(|page| page["failed"] != true),
            "projectId": project,
            "pages": pages,
            "chats": chats
        }))
    }

    /// Creates the conversation from the pulled key packages, then publishes
    /// its welcomes.
    async fn establish_pulled(&self, storage_key: [u8; 32], project: &str, pull: Pull, events: Vec<Value>) -> Result<Response> {
        let relays = pull.relays.clone();
        let operation_id = pull.operation_id.clone();
        let sql = self.sql.clone();
        let project_for_group = project.to_owned();
        let conversation = pull.conversation;
        let migration_source = pull.migration_source;
        let created = self
            .state
            .block_concurrency_while(async move {
                Ok(establish_from(
                    &sql,
                    storage_key,
                    &project_for_group,
                    &operation_id,
                    relays,
                    events,
                    &conversation,
                    migration_source.as_deref(),
                )
                .await)
            })
            .await?;
        let mut response = created.map_err(|error| Error::RustError(sanitize(&error)))?;
        if pull.fault.as_deref() == Some("before_welcome_publish") {
            return self.respond(storage_key, project, response).await;
        }
        self.publish_welcomes(storage_key, project, &mut response).await?;
        self.respond(storage_key, project, response).await
    }

    /// Publishes each welcome in the response to its publication relays and
    /// writes the resulting message phase back into the response.
    async fn publish_welcomes(&self, storage_key: [u8; 32], project: &str, response: &mut Value) -> Result<()> {
        let relays = response
            .get("publicationRelays")
            .and_then(|value| value.as_array())
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_owned))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        let Some(welcomes) = response.get("welcomes").and_then(|value| value.as_array()).cloned() else {
            return Ok(());
        };
        for welcome in welcomes {
            let message: TransportMessage = serde_json::from_value(welcome)
                .map_err(|error| Error::RustError(error.to_string()))?;
            let event = Session::transport_json(&message)
                .map_err(|error| Error::RustError(error.to_string()))?;
            let operation_id = response["operationId"].as_str().unwrap_or_default().to_string();
            let phase = publish_and_record(
                &self.state,
                &self.sql,
                storage_key,
                project,
                &operation_id,
                "message",
                &relays,
                &event,
                self.allow_loopback,
            )
            .await?;
            response["messagePhase"] = json!(phase);
            response["messageState"] = json!(phase);
        }
        Ok(())
    }

    /// Publishes the message or push the command prepared.
    async fn publish_prepared(&self, storage_key: [u8; 32], project: &str, publish: Publish, response: &mut Value) -> Result<()> {
        let kind = match publish.kind {
            PublishKind::Message => "message",
            PublishKind::Push => "push",
        };
        let phase = publish_and_record(
            &self.state,
            &self.sql,
            storage_key,
            project,
            &publish.operation_id,
            kind,
            &publish.relays,
            &publish.event,
            self.allow_loopback,
        )
        .await?;
        if kind == "message" {
            response["messagePhase"] = json!(phase);
            response["messageState"] = json!(phase);
        } else {
            response["pushPhase"] = json!(phase);
            response["pushState"] = json!(phase);
        }
        Ok(())
    }

    /// Builds the push work for an operation in a gated step.
    async fn gated_prepare_push(&self, storage_key: [u8; 32], project: &str, operation_id: &str, rediscovery: bool) -> Result<PushWork> {
        let sql = self.sql.clone();
        let allow_loopback = self.allow_loopback;
        let project_for_push = project.to_owned();
        let operation_for_push = operation_id.to_owned();
        self.state
            .block_concurrency_while(async move {
                Ok(prepare_push(
                    &sql,
                    storage_key,
                    &project_for_push,
                    &operation_for_push,
                    allow_loopback,
                    rediscovery,
                )
                .await)
            })
            .await?
            .map_err(|error| Error::RustError(sanitize(&error)))
    }

    /// Reads the inbox relay lists of push servers that have none stored and
    /// admits them in a gated step.
    async fn discover_inboxes(&self, storage_key: [u8; 32], project: &str, work: &PushWork) -> Result<()> {
        let allow_loopback = self.allow_loopback;
        let mut found = Vec::new();
        for server in &work.discover {
            let filter = json!({"kinds": [10050], "authors": [server], "limit": 8});
            if let Ok(events) = relay::fetch_events(&work.discovery_relays, filter, allow_loopback).await {
                found.extend(events);
            }
        }
        let sql = self.sql.clone();
        let project_for_inbox = project.to_owned();
        let servers = work.discover.clone();
        let admitted = self
            .state
            .block_concurrency_while(async move {
                Ok(admit_inboxes(&sql, storage_key, &project_for_inbox, &servers, found, allow_loopback).await)
            })
            .await?;
        admitted.map_err(|error| Error::RustError(sanitize(&error)))
    }

    /// Sends the push triggers that follow an accepted message, discovering
    /// push-server inboxes first when none are stored.
    async fn publish_push(&self, storage_key: [u8; 32], project: &str, operation_id: &str, response: &mut Value) -> Result<()> {
        let mut prepared = self.gated_prepare_push(storage_key, project, operation_id, false).await?;
        if !prepared.discover.is_empty() && !prepared.discovery_relays.is_empty() {
            self.discover_inboxes(storage_key, project, &prepared).await?;
            prepared = self.gated_prepare_push(storage_key, project, operation_id, true).await?;
        }
        let jobs = prepared.jobs;
        if jobs.is_empty() {
            if let Some(phase) = prepared.phase {
                response["pushPhase"] = json!(phase);
                response["pushState"] = json!(phase);
            }
        }
        for (event, relays) in jobs {
            let operation_id = response["operationId"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let phase = publish_and_record(
                &self.state,
                &self.sql,
                storage_key,
                project,
                &operation_id,
                "push",
                &relays,
                &event,
                self.allow_loopback,
            )
            .await?;
            response["pushPhase"] = json!(phase);
            response["pushState"] = json!(phase);
            if let Some(event_id) = event.get("id").and_then(|item| item.as_str()) {
                if response["pushEventId"].is_null() {
                    response["pushEventId"] = json!(event_id);
                }
            }
        }
        Ok(())
    }
}
