//! Allowlisted evidence from the private Marmot authority. Upstream text is
//! never part of this contract.

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Binding,
    Request,
    Authenticate,
    Invoke,
    OpenAccount,
    VerifyHistory,
    AuthorizeConversation,
    Admit,
    PersistAdmission,
    PublishMessage,
    PreparePush,
    DiscoverNotificationServer,
    PublishPush,
    ReadResponse,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Admission {
    Unknown,
    NotAttempted,
    Admitted,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    BindingUnavailable,
    InternalAuthenticationRejected,
    InvalidRequest,
    InvocationFailed,
    AuthorityHttpError,
    AccountUninitialized,
    AccountUnavailable,
    ConversationUnavailable,
    ConversationIdentityMismatch,
    RecipientAuthorizationFailed,
    SnapshotIntegrityFailed,
    HistoricalIndexIntegrityFailed,
    AdmissionRejected,
    AdmissionUncertain,
    EpochUnsettled,
    EpochChanged,
    EpochRepairRequired,
    RelayPublicationRejected,
    RelayPublicationTimedOut,
    RelayPublicationUncertain,
    RecipientTokenUnavailable,
    NotificationServerDiscoveryFailed,
    NotificationTriggerPublicationFailed,
    StorageCapacityExhausted,
    RuntimeDeadlineExceeded,
    InvalidResponseContract,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Failure {
    pub code: Code,
    pub stage: Stage,
    pub retryable: bool,
    pub admission: Admission,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
}

impl Failure {
    pub fn new(code: Code, stage: Stage, retryable: bool, admission: Admission) -> Self {
        Self {
            code,
            stage,
            retryable,
            admission,
            http_status: None,
        }
    }

    pub fn with_status(mut self, status: u16) -> Self {
        self.http_status = Some(status);
        self
    }

    pub fn from_response(
        status: u16,
        value: &Value,
        project: &str,
        operation: Option<&str>,
    ) -> Self {
        if value["ok"] == false
            && value["projectId"].as_str() == Some(project)
            && value["operationId"].as_str() == operation
        {
            if let Ok(error) = serde_json::from_value::<Self>(value["failure"].clone()) {
                if error.http_status.is_none() {
                    return error.with_status(status);
                }
            }
        }
        let (code, stage, retryable) = match status {
            401 => (
                Code::InternalAuthenticationRejected,
                Stage::Authenticate,
                false,
            ),
            200..=299 => (Code::InvalidResponseContract, Stage::ReadResponse, true),
            _ => (Code::AuthorityHttpError, Stage::ReadResponse, true),
        };
        Self::new(code, stage, retryable, Admission::Unknown).with_status(status)
    }

    pub fn code_string(self) -> String {
        serde_json::to_value(self.code)
            .expect("unit variant serializes")
            .as_str()
            .expect("unit variant is a string")
            .to_owned()
    }

    pub fn stored(self) -> String {
        format!(
            "marmot_failure:{}",
            serde_json::to_string(&self).expect("failure serializes")
        )
    }

    pub fn from_stored(value: &str) -> Option<Self> {
        serde_json::from_str(value.strip_prefix("marmot_failure:")?).ok()
    }
}

/// A failed row reduced to counters and an error code. The raw error is
/// used only to recognize a stored failure. Anything else is `unclassified`.
pub fn dead_letter_code(value: Option<&str>) -> String {
    value
        .and_then(Failure::from_stored)
        .map(Failure::code_string)
        .unwrap_or_else(|| "unclassified".to_string())
}

pub fn dead_letter_document(rows: &[serde_json::Value]) -> serde_json::Value {
    serde_json::json!({ "deadLetters": rows })
}

pub fn public_error(value: Option<&str>) -> Option<String> {
    let value = value?;
    Some(Failure::from_stored(value).map_or_else(|| value.to_owned(), Failure::code_string))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_dead_letter_export_drops_a_secret_bearing_error() {
        let secret = "nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq Bearer abc";
        assert_eq!(dead_letter_code(Some(secret)), "unclassified");
        let document = dead_letter_document(&[json!({
            "destination": "marmot",
            "messageState": "failed",
            "attemptCount": 3,
            "messageAttempts": 2,
            "pushAttempts": 1,
            "updatedAt": 1,
            "errorCode": dead_letter_code(Some(secret)),
        })]);
        let text = document.to_string();
        assert!(!text.contains("nsec1"));
        assert!(!text.contains("Bearer"));
        assert!(text.contains("unclassified"));
    }

    #[test]
    fn consumes_only_allowlisted_failure_for_the_correlated_operation() {
        let error = Failure::new(
            Code::EpochUnsettled,
            Stage::Admit,
            true,
            Admission::NotAttempted,
        );
        let mut reply = json!({
            "ok": false, "projectId": "nostrmash", "operationId": "alt_test",
            "failure": error, "internal": "sensitive upstream message",
        });
        assert_eq!(
            Failure::from_response(400, &reply, "nostrmash", Some("alt_test")),
            error.with_status(400)
        );
        assert_eq!(
            Failure::from_response(400, &reply, "nostrmash", Some("alt_other")).code,
            Code::AuthorityHttpError
        );
        reply["failure"]["cause"] = json!("sensitive upstream message");
        let rejected = Failure::from_response(400, &reply, "nostrmash", Some("alt_test"));
        assert_eq!(rejected.code, Code::AuthorityHttpError);
        assert!(!rejected.stored().contains("sensitive"));
    }
}
