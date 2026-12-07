//! The commands a sender accepts. Each one runs against an open session inside
//! the concurrency gate and returns the response body; relay I/O happens later.

use super::*;

/// Runs one command against an open session and returns its response body.
pub(super) async fn dispatch(
    session: &Session,
    project: &str,
    allow_loopback: bool,
    command: &Command,
) -> std::result::Result<Value, String> {
    let operation_id = command
        .operation_id
        .clone()
        .or(command.operation_id_camel.clone());
    let project_field = command
        .project_id
        .clone()
        .or(command.project_id_camel.clone());
    match command.op.as_str() {
        "onboard" | "init" => op_onboard(session, project, allow_loopback, command, operation_id, project_field),
        "key_package" | "maintain" => op_key_package(session).await,
        "create_group" => op_create_group(session, allow_loopback, command, operation_id).await,
        "join_welcome" => op_join_welcome(session, command).await,
        "ingest" => op_ingest(session, command).await,
        "migrate_cancel" => op_migrate_cancel(session, command),
        "migrate_commit" => op_migrate_commit(session, command),
        "send" | "deliver" | "migrate_test" => op_send(session, project, command, operation_id).await,
        "self_update" => op_self_update(session, command, operation_id).await,
        "ack" | "confirm" => op_acknowledge_synthetic(session, allow_loopback, command, operation_id).await,
        "publication" => op_stored_publication(session, operation_id),
        "reconcile" => op_reconcile(session, project, operation_id),
        "readiness" => op_readiness(session, project, command),
        "stage_push" => op_stage_push(session, allow_loopback, command, operation_id).await,
        other => Err(format!("unknown operation {other}")),
    }
}

/// Binds the account to its project and recipient.
fn op_onboard(session: &Session, project: &str, allow_loopback: bool, command: &Command, operation_id: Option<String>, project_field: Option<String>) -> std::result::Result<Value, String> {
    let requested = project_field.unwrap_or_else(|| project.to_owned());
    if requested != project {
        return Err("project id does not match the durable object".into());
    }
    let operation = operation_id.ok_or("operationId is required")?;
    let recipient = command.recipient.clone().unwrap_or_default();
    if !valid_name(&operation) || recipient.len() != 64 {
        return Err("onboarding identity is invalid".into());
    }
    if !command.relays.is_empty() {
        relay::validate_relays(&command.relays, allow_loopback)?;
    }
    let reused = session
        .configure(project, &recipient, &command.relays, command.replace)
        .map_err(|error| error.to_string())?;
    Ok(outcome(
        &operation,
        "not_submitted",
        None,
        "not_required",
        None,
        "onboarding",
        true,
        json!({
            "reused": reused,
            "pubkey": session.public_key_hex(),
            "projectId": project
        }),
    ))
}

/// Returns the stored key package event for publication.
async fn op_key_package(session: &Session) -> std::result::Result<Value, String> {
    let event = session
        .ensure_key_package_event()
        .await
        .map_err(|error| error.to_string())?;
    let bytes_hex = Session::encoded_package_hex(&event).map_err(|error| error.to_string())?;
    Ok(json!({
        "ok": true,
        "operationId": "key-package",
        "bytesHex": bytes_hex,
        "protocolProfile": "current",
        "pubkey": session.public_key_hex(),
        "event": event,
        "maintenance": "republish_stored_key_package"
    }))
}

/// Creates a group from decoded member packages and returns its welcomes.
async fn op_create_group(session: &Session, allow_loopback: bool, command: &Command, operation_id: Option<String>) -> std::result::Result<Value, String> {
    let operation = operation_id.ok_or("operationId is required")?;
    relay::validate_relays(&command.relays, allow_loopback)?;
    let members = decode_members(&command.members)?;
    let name = command.name.clone().unwrap_or_else(|| "watchdog".into());
    let (group_id, welcomes) = session
        .create_group(&operation, &name, members, command.relays.clone())
        .await
        .map_err(|error| error.to_string())?;
    Ok(outcome(
        &operation,
        "accepted_pending",
        welcomes.first().map(Session::message_id_hex),
        "not_required",
        None,
        "prepared_welcome",
        false,
        json!({
            "groupIdHex": hex::encode(group_id.as_slice()),
            "welcomes": welcomes
        }),
    ))
}

/// Joins the group a welcome invites this account to.
async fn op_join_welcome(session: &Session, command: &Command) -> std::result::Result<Value, String> {
    let welcome = decode_message(command.welcome.clone())?;
    session
        .join_welcome(welcome)
        .await
        .map_err(|error| error.to_string())?;
    Ok(json!({"joined": true}))
}

/// Processes one group message and returns the chats it carried.
async fn op_ingest(session: &Session, command: &Command) -> std::result::Result<Value, String> {
    let message = decode_message(command.message.clone())?;
    let chats = session.ingest(message).await.map_err(|error| error.to_string())?;
    Ok(json!({"chats": chats}))
}

/// Cancels a pending migration unless its test message is still in flight.
fn op_migrate_cancel(session: &Session, command: &Command) -> std::result::Result<Value, String> {
    let id = migration_id(command)?;
    let mut binding = session.binding().map_err(|error| error.to_string())?;
    let saved = binding.migrations.get_mut(id).ok_or("migration has not been prepared")?;
    if !saved.pending() {
        return Ok(migration_view(id, saved));
    }
    if session.storage().publication(&migration_test_id(id)).map_err(|error| error.to_string())?
        .is_some_and(|row| !row.settled()) {
        let mut view = migration_view(id, saved);
        view["blockedBy"] = json!("migration_test_pending");
        return Ok(view);
    }
    saved.cancelled = true;
    let response = migration_view(id, saved);
    session.storage().set_binding(binding, false).map_err(|error| error.to_string())?;
    Ok(response)
}

/// Cuts over to the migration target once its test was accepted and the source is drained.
fn op_migrate_commit(session: &Session, command: &Command) -> std::result::Result<Value, String> {
    let id = migration_id(command)?;
    let mut binding = session.binding().map_err(|error| error.to_string())?;
    let saved = binding.migrations.get(id).cloned().ok_or("migration has not been prepared")?;
    if !saved.pending() {
        return Ok(migration_view(id, &saved));
    }
    if binding.group_id_hex.as_deref() != Some(saved.source_group.as_str()) {
        return Err("active conversation changed".into());
    }
    let target = validate_target_profile(session, &saved, &command.conversation)?;
    let test = migration_test_id(id);
    let accepted = if let Some(row) = session.storage().publication(&test).map_err(|error| error.to_string())? {
        row.group_id == target && row.message_phase == "relay_accepted"
            && row.push_phase == "relay_accepted" && row.settled()
    } else if let Some(row) = session.storage().tombstone(&test).map_err(|error| error.to_string())? {
        row.group_id == target && row.message_phase == "relay_accepted" && row.push_phase == "relay_accepted"
    } else {
        false
    };
    let blocked = if !migration_target_ready(session, &saved, &target)? {
        Some("migration_target_not_ready")
    } else if !accepted {
        Some("migration_test_pending")
    } else if session.storage().group_has_unsettled_publications(&saved.source_group).map_err(|error| error.to_string())? {
        Some("source_operations_pending")
    } else {
        None
    };
    if let Some(blocked) = blocked {
        let mut view = migration_view(id, &saved);
        view["blockedBy"] = json!(blocked);
        return Ok(view);
    }
    let mut saved = saved;
    saved.committed = true;
    binding.group_id_hex = Some(saved.target_group.clone());
    binding.nostr_group_hex = Some(saved.target_route.clone());
    binding.welcome_relays.clone_from(&saved.welcome_relays);
    binding.migrations.insert(id.to_owned(), saved.clone());
    session.storage().set_binding(binding, false).map_err(|error| error.to_string())?;
    Ok(migration_view(id, &saved))
}

/// Prepares a chat message: a direct send, a routed delivery, or a migration test.
async fn op_send(session: &Session, project: &str, command: &Command, operation_id: Option<String>) -> std::result::Result<Value, String> {
    let operation = operation_id.ok_or("operationId is required")?;
    let (operation, group_id, text) = if command.op == "migrate_test" {
        let id = migration_id(command)?;
        let binding = session.binding().map_err(|error| error.to_string())?;
        let saved = binding.migrations.get(id).ok_or("migration has not been prepared")?;
        if !saved.pending() {
            return Ok(migration_view(id, saved));
        }
        let target = validate_target_profile(session, saved, &command.conversation)?;
        if !migration_target_ready(session, saved, &target)? {
            let mut view = migration_view(id, saved);
            view["blockedBy"] = json!("migration_target_not_ready");
            return Ok(view);
        }
        (migration_test_id(id), target, format!("Nostr Watchdog {project} conversation migration test ({id})."))
    } else {
        if operation.starts_with("migration-test:") {
            return Err("operation id is reserved for migration".into());
        }
        let group_id = if command.op == "deliver" {
            // A retry of an admitted operation retains its original group
            // after cutover, even if the caller lost the admission reply.
            if let Some(row) = session.storage().publication(&operation).map_err(|error| error.to_string())? {
                row.group_id
            } else if let Some(row) = session.storage().tombstone(&operation).map_err(|error| error.to_string())? {
                row.group_id
            } else {
                decode_group(session.binding().map_err(|error| error.to_string())?.group_id_hex)?
            }
        } else {
            decode_group(command.group_id_hex.clone().or(command.group_id_hex_camel.clone()))?
        };
        (operation, group_id, command.text.clone().unwrap_or_default())
    };
    if text.len() > 16 * 1024 {
        return Err("alert text is too large".into());
    }
    let message = match session.send_chat(&operation, &group_id, &text).await {
        Ok(message) => message,
        Err(marmot_worker_runtime::SessionError::Retired(_)) => {
            return retired_outcome(session, &operation);
        }
        Err(error) => return Err(error.to_string()),
    };
    let stored = session
        .storage()
        .publication(&operation)
        .map_err(|error| error.to_string())?
        .ok_or("publication missing after send")?;
    Ok(outcome(
        &operation,
        &stored.message_phase,
        Some(Session::message_id_hex(&message)),
        &stored.push_phase,
        stored.push_event_id.clone(),
        "prepared_message",
        false,
        with_counters(
            json!({
                "message": message,
                "groupIdHex": hex::encode(group_id.as_slice())
            }),
            stored.message_attempts,
            stored.push_attempts,
            stored.started_at_ms,
        ),
    ))
}

/// Prepares a self-update commit for the group.
async fn op_self_update(session: &Session, command: &Command, operation_id: Option<String>) -> std::result::Result<Value, String> {
    let operation = operation_id.ok_or("operationId is required")?;
    let group_id = decode_group(command.group_id_hex.clone().or(command.group_id_hex_camel.clone()))?;
    let (message, pending) = session
        .self_update(&operation, &group_id)
        .await
        .map_err(|error| error.to_string())?;
    Ok(outcome(
        &operation,
        "accepted_pending",
        Some(Session::message_id_hex(&message)),
        "not_required",
        None,
        "prepared_commit",
        false,
        json!({"pending": pending, "message": message}),
    ))
}

/// Records a synthetic relay acknowledgement. Loopback tests only.
async fn op_acknowledge_synthetic(session: &Session, allow_loopback: bool, command: &Command, operation_id: Option<String>) -> std::result::Result<Value, String> {
    if !allow_loopback {
        return Err("synthetic acknowledgement is test-only".into());
    }
    let operation = operation_id.ok_or("operationId is required")?;
    let accepted = command.accepted.unwrap_or(true);
    session
        .note_publication(&operation, accepted)
        .await
        .map_err(|error| error.to_string())?;
    let stored = session
        .storage()
        .publication(&operation)
        .map_err(|error| error.to_string())?
        .ok_or("publication missing")?;
    Ok(outcome(
        &operation,
        &stored.message_phase,
        Some(Session::message_id_hex(&stored.message)),
        &stored.push_phase,
        stored.push_event_id.clone(),
        "publication_recorded",
        stored.message_phase == "relay_accepted" || stored.message_phase == "rejected",
        with_counters(json!({}), stored.message_attempts, stored.push_attempts, stored.started_at_ms),
    ))
}

/// Reports the stored publication for an operation.
fn op_stored_publication(session: &Session, operation_id: Option<String>) -> std::result::Result<Value, String> {
    let operation = operation_id.ok_or("operationId is required")?;
    let stored = session
        .storage()
        .publication(&operation)
        .map_err(|error| error.to_string())?
        .ok_or("publication missing")?;
    Ok(outcome(
        &operation,
        &stored.message_phase,
        Some(Session::message_id_hex(&stored.message)),
        &stored.push_phase,
        stored.push_event_id.clone(),
        "stored_publication",
        stored.message_phase == "relay_accepted",
        with_counters(
            json!({
                "message": stored.message,
                "groupIdHex": hex::encode(stored.group_id.as_slice())
            }),
            stored.message_attempts,
            stored.push_attempts,
            stored.started_at_ms,
        ),
    ))
}

/// Reports what is known about an operation without sending anything.
fn op_reconcile(session: &Session, project: &str, operation_id: Option<String>) -> std::result::Result<Value, String> {
    let operation = operation_id.ok_or("operationId is required")?;
    if let Some(stored) = session
        .storage()
        .publication(&operation)
        .map_err(|error| error.to_string())?
    {
        return Ok(outcome(
            &operation,
            &stored.message_phase,
            Some(Session::message_id_hex(&stored.message)),
            &stored.push_phase,
            stored.push_event_id.clone(),
            "reconcile",
            stored.message_phase == "relay_accepted"
                && matches!(
                    stored.push_phase.as_str(),
                    "relay_accepted" | "rejected" | "not_required" | "terminal_failure" | "expired"
                ),
            with_counters(
                json!({"message": stored.message}),
                stored.message_attempts,
                stored.push_attempts,
                stored.started_at_ms,
            ),
        ));
    }
    if session.storage().tombstone(&operation).map_err(|error| error.to_string())?.is_some() {
        return retired_outcome(session, &operation);
    }
    Ok(json!({
        "ok": true,
        "projectId": project,
        "operationId": operation,
        "admission": "absent",
        "disposition": "reconcile"
    }))
}

/// Reports account, conversation, migration and push readiness.
fn op_readiness(session: &Session, project: &str, command: &Command) -> std::result::Result<Value, String> {
    let binding = session.binding().map_err(|error| error.to_string())?;
    let tokens = if let Some(group) = binding.group_id_hex.clone() {
        session
            .select_push_tokens(&decode_group(Some(group))?)
            .map(|rows| rows.len())
            .unwrap_or(0)
    } else {
        0
    };
    let onboarding = session.onboarding_view().map_err(|error| error.to_string())?;
    let (profile, devices) = if let Some(group) = binding.group_id_hex.clone() {
        let group = decode_group(Some(group))?;
        let profile = session.conversation_profile(&group).ok().flatten();
        let devices = session.conversation_membership(&group).ok().flatten();
        (profile, devices)
    } else {
        (None, None)
    };
    let pending = binding.migrations.iter().find(|(_, saved)| saved.pending()).map(|(id, saved)| {
        let mut view = migration_view(id, saved);
        if let Ok(target) = decode_group(Some(saved.target_group.clone())) {
            view["onboarding"] = session.conversation_onboarding_view(&saved.target_group).unwrap_or(Value::Null);
            view["canonicalMembership"] = json!(session.conversation_membership(&target).ok().flatten().is_some());
            view["recipientTokenCount"] = json!(session.select_push_tokens(&target).map_or(0, |rows| rows.len()));
            view["testReady"] = json!(migration_target_ready(session, saved, &target).unwrap_or(false));
        }
        view
    });
    let key_package_ready = session.storage().publication("key-package")
        .map_err(|error| error.to_string())?.is_some_and(|row| row.message_phase == "relay_accepted");
    Ok(json!({
        "ok": true,
        "projectId": project,
        "account": true,
        "pubkey": session.public_key_hex(),
        "groupIdHex": binding.group_id_hex,
        "groupBound": binding.group_id_hex.is_some(),
        "recipient": binding.recipient_hex,
        "recipientTokenCount": tokens,
        "onboarding": onboarding,
        "canonicalMembership": devices.is_some(),
        "configuredConversationMode": command.conversation.mode,
        "activeConversationMode": profile.as_ref().map(|config| config.mode),
        "migrationRequired": profile.as_ref().is_some_and(|active| active != &command.conversation),
        "pendingMigration": pending,
        "recipientAccounts": u8::from(devices.is_some()),
        "recipientDevices": devices,
        "keyPackagePublished": key_package_ready,
        "storageIntegrity": "checked",
        "phoneDelivery": false
    }))
}

/// Stages a push trigger for an injected token. Loopback tests only.
async fn op_stage_push(session: &Session, allow_loopback: bool, command: &Command, operation_id: Option<String>) -> std::result::Result<Value, String> {
    if !allow_loopback {
        return Err("token injection is test-only".into());
    }
    let operation = operation_id.ok_or("operationId is required")?;
    let server = command.server_pubkey_hex.clone().ok_or("serverPubkeyHex is required")?;
    let token = hex::decode(command.encrypted_token_hex.clone().unwrap_or_default())
        .map_err(|_| "encrypted token is not hex".to_owned())?;
    let trigger = notification_gift_wrap(&server, &[token])
        .await
        .map_err(|error| error.to_string())?;
    let bytes = serde_json::to_vec(&trigger).map_err(|error| error.to_string())?;
    let stored = session.stage_push(&operation, &bytes).map_err(|error| error.to_string())?;
    let publication = session
        .storage()
        .publication(&operation)
        .map_err(|error| error.to_string())?
        .ok_or("publication missing after push staging")?;
    Ok(outcome(
        &operation,
        &publication.message_phase,
        Some(Session::message_id_hex(&publication.message)),
        "prepared",
        None,
        "prepared_push",
        false,
        with_counters(
            json!({"trigger": serde_json::from_slice::<Value>(&stored).unwrap_or(Value::Null)}),
            publication.message_attempts,
            publication.push_attempts,
            publication.started_at_ms,
        ),
    ))
}
