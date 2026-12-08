//! Marmot onboarding metadata. Group state and keys live in MDK storage, not here.

statements! {
    /// Records one onboarding request. A repeated operation id is ignored.
    RECORD_ONBOARD_HISTORY = "INSERT OR IGNORE INTO marmot_onboard_history (
   project_id, operation_id, replace_requested, requested_at, engine_status
) VALUES (?1, ?2, ?3, ?4, 'onboard_requested')";

    /// The engine status and current operation id of one project.
    ONBOARD_STATE = "SELECT engine_status, onboard_idempotency_key FROM marmot_projects WHERE project_id = ?1";

    /// Stores the Marmot routing metadata for one project.
    UPSERT_PROJECT = "INSERT INTO marmot_projects (
    project_id, pubkey, conversation_id, group_id_hex, peer_pubkey, last_sync_at,
    last_sync_error, key_package_published_at, engine_status, updated_at
) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
ON CONFLICT(project_id) DO UPDATE SET
    pubkey = excluded.pubkey,
    conversation_id = excluded.conversation_id,
    group_id_hex = excluded.group_id_hex,
    peer_pubkey = excluded.peer_pubkey,
    last_sync_at = excluded.last_sync_at,
    last_sync_error = excluded.last_sync_error,
    key_package_published_at = excluded.key_package_published_at,
    engine_status = excluded.engine_status,
    updated_at = excluded.updated_at";

    /// The Marmot routing metadata for one project.
    READ_PROJECT = "SELECT project_id, pubkey, conversation_id, group_id_hex, peer_pubkey, last_sync_at, last_sync_error, key_package_published_at, engine_status FROM marmot_projects WHERE project_id = ?1";
}
