//! Marmot onboarding metadata. Group state and keys live in MDK storage, not here.

statements! {
    /// Records one onboarding request. A repeated operation id is ignored.
    RECORD_ONBOARD_HISTORY = "INSERT OR IGNORE INTO marmot_onboard_history (
   project_id, operation_id, replace_requested, requested_at, engine_status
) VALUES (?1, ?2, ?3, ?4, 'onboard_requested')";

    /// The engine status and current operation id of one project.
    ONBOARD_STATE = "SELECT engine_status, onboard_idempotency_key FROM marmot_projects WHERE project_id = ?1";
}
