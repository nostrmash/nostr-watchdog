//! One Marmot account-device backed by [`mdk_do_storage::MemoryMdkStorage`].
//!
//! Each call builds an official [`cgka_engine::Engine`], hydrates stored groups,
//! and drops the engine before the caller seals the snapshot. The engine is
//! the only MLS implementation. This crate does not publish to relays.

pub mod clock;
pub use watchdog_core::marmot_failure;
pub mod inbox;
pub mod publication;
pub mod push;

pub use mdk_do_storage::{
    CapacityReading, HistoryManifest, MAX_DOCUMENT_BYTES,
    verify_tombstone, stamp_tombstone, ConversationMigration, OperationTombstone, ServerRelays, StoredWake,
};
pub use watchdog_core::marmot_conversation::{ConversationConfig, MarmotConversationMode};

use std::sync::Arc;

use cgka_engine::account_identity_proof::{
    AccountIdentityProofRequest, AccountIdentityProofSigner,
};
use cgka_engine::{Engine, EngineBuilder, FeatureRegistry};
use cgka_traits::app_event::{MARMOT_APP_EVENT_KIND_CHAT, MarmotAppEvent};
use cgka_traits::app_components::{
    AppComponentData, DEVICE_ROSTER_COMPONENT_ID, NOSTR_ROUTING_COMPONENT_ID, NostrRoutingV1,
    decode_nostr_routing_v1, default_group_components, encode_nostr_routing_v1,
};
use cgka_traits::group::ProtocolProfile;
use cgka_traits::maintenance::PeriodicMaintenancePolicy;
use cgka_traits::storage::{CommittedRosterStorage, GroupStorage, MaintenanceStorage, MessageStorage};
use cgka_traits::{
    CgkaEngine, CreateGroupRequest, EpochId, GroupEvent, GroupId, KeyPackage, MemberId,
    PendingStateRef, SendIntent, SendResult, TransportMessage,
};
use k256::schnorr::SigningKey;
use k256::schnorr::signature::hazmat::PrehashSigner;
use mdk_do_storage::{
    AccountBinding, MemoryMdkStorage, PersistError, PreparedPublication, PublicationRecord, SealBinding,
};
use nostr::key::{Keys, SecretKey};
use sha2::{Digest, Sha256};
use transport_nostr_peeler::NostrMlsPeeler;

#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    #[error("storage: {0}")]
    Storage(String),
    #[error("engine: {0}")]
    Engine(String),
    #[error("alert {alert_id} is already bound to a different payload")]
    AlertConflict { alert_id: String },
    #[error("publication {0} is missing")]
    MissingPublication(String),
    #[error("randomness failed")]
    Random,
    #[error("account secret does not match the Nostr identity")]
    IdentityMismatch,
    #[error("operation {operation_id} is already bound to a different group or kind")]
    OperationConflict { operation_id: String },
    #[error("operation {0} is retired and cannot be encrypted again")]
    Retired(String),
    #[error("push requires an accepted application message")]
    PushBeforeAcceptance,
    #[error("recipient is not a current group member")]
    RecipientAbsent,
    #[error("group contains a member outside the authorized set")]
    UnauthorizedMember,
    #[error("group epoch is unsettled")]
    EpochUnsettled,
    #[error("group epoch changed before encryption")]
    EpochChanged,
    #[error("group epoch requires repair")]
    EpochRepairRequired,
}

pub struct Session {
    storage: MemoryMdkStorage,
    keys: Keys,
    proof: Arc<ProofSigner>,
    committed_plain_bytes: Option<usize>,
}

impl Session {
    pub fn generate() -> Result<Self, SessionError> {
        let mut secret = [0u8; 32];
        for _ in 0..8 {
            getrandom::getrandom(&mut secret).map_err(|_| SessionError::Random)?;
            if let Ok(session) = Self::bind(MemoryMdkStorage::empty(), secret) {
                return Ok(session);
            }
        }
        Err(SessionError::IdentityMismatch)
    }

    /// Import an existing project sender secret. The public key must match the
    /// Nostr identity derived from those 32 bytes.
    pub fn import(secret: [u8; 32]) -> Result<Self, SessionError> {
        Self::bind(MemoryMdkStorage::empty(), secret)
    }

    pub fn open(
        storage_key: &[u8; 32],
        project_id: &str,
        account_hex: &str,
        sealed: &[u8],
    ) -> Result<Self, SessionError> {
        let (document, plain_bytes) = mdk_do_storage::open_sealed_with_size(
            storage_key,
            SealBinding {
                project_id,
                account_hex,
            },
            sealed,
        )
        .map_err(persist)?;
        let storage = MemoryMdkStorage::from_document(document).map_err(persist)?;
        let secret = storage
            .account_secret()
            .ok_or_else(|| SessionError::Storage("account secret is missing".into()))?;
        let mut session = Self::bind(storage, secret)?;
        session.committed_plain_bytes = Some(plain_bytes);
        if session.public_key_hex() != account_hex.to_ascii_lowercase() {
            return Err(SessionError::IdentityMismatch);
        }
        Ok(session)
    }

    pub fn committed_plain_bytes(&self) -> Option<usize> {
        self.committed_plain_bytes
    }

    pub fn seal(&self, storage_key: &[u8; 32], project_id: &str) -> Result<Vec<u8>, SessionError> {
        let document = self.storage.to_document().map_err(persist)?;
        mdk_do_storage::seal(
            storage_key,
            SealBinding {
                project_id,
                account_hex: &self.public_key_hex(),
            },
            &document,
        )
        .map_err(persist)
    }

    /// Observers queued by MDK. Run them only after the Durable Object
    /// compare-and-swap commits. A losing writer drops them unrun.
    pub fn take_commit_hooks(&self) -> Vec<Box<dyn FnOnce() + Send + 'static>> {
        self.storage.drain_commit_hooks()
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.keys.public_key().to_bytes())
    }

    pub fn storage(&self) -> &MemoryMdkStorage {
        &self.storage
    }

    pub fn revision(&self) -> Result<u64, SessionError> {
        self.storage.revision().map_err(map_storage)
    }

    pub fn binding(&self) -> Result<AccountBinding, SessionError> {
        self.storage.binding().map_err(map_storage)
    }

    /// Bind this Durable Object to one project, recipient, and relay set.
    /// A different recipient is refused once a group exists.
    pub fn configure(
        &self,
        project_id: &str,
        recipient_hex: &str,
        relays: &[String],
        replace: bool,
    ) -> Result<bool, SessionError> {
        let existing = self.binding()?;
        let reused = !existing.project_id.is_empty();
        self.storage
            .set_binding(
                AccountBinding {
                    project_id: project_id.to_owned(),
                    recipient_hex: recipient_hex.to_ascii_lowercase(),
                    extra_recipients: existing.extra_recipients,
                    relays: if relays.is_empty() {
                        existing.relays
                    } else {
                        relays.to_vec()
                    },
                    welcome_relays: existing.welcome_relays,
                    nostr_group_hex: existing.nostr_group_hex,
                    group_id_hex: existing.group_id_hex,
                    migrations: existing.migrations,
                },
                replace,
            )
            .map_err(map_storage)?;
        Ok(reused)
    }

    pub async fn fresh_key_package(&self) -> Result<KeyPackage, SessionError> {
        let mut engine = self.engine()?;
        let package = engine.fresh_key_package().await.map_err(map_engine)?;
        self.note_epochs()?;
        Ok(package)
    }

    pub async fn create_group(
        &self,
        operation_id: &str,
        name: &str,
        members: Vec<KeyPackage>,
        relays: Vec<String>,
    ) -> Result<(GroupId, Vec<TransportMessage>), SessionError> {
        self.create_conversation(operation_id, name, members, relays, None).await
    }

    pub async fn create_conversation(
        &self,
        operation_id: &str,
        name: &str,
        members: Vec<KeyPackage>,
        relays: Vec<String>,
        migration: Option<(&str, &str)>,
    ) -> Result<(GroupId, Vec<TransportMessage>), SessionError> {
        if let Some(existing) = self.storage.publication(operation_id).map_err(map_storage)? {
            if existing.operation_kind != "welcome" {
                return Err(SessionError::OperationConflict {
                    operation_id: operation_id.to_owned(),
                });
            }
            let welcomes = if existing.welcomes.is_empty() {
                vec![existing.message.clone()]
            } else {
                existing.welcomes.clone()
            };
            return Ok((existing.group_id, welcomes));
        }
        let mut binding = self.binding()?;
        if binding.group_id_hex.is_some() && migration.is_none() {
            return Err(SessionError::Engine(
                "conversation already exists".into(),
            ));
        }
        let mut nostr_group_id = [0u8; 32];
        getrandom::getrandom(&mut nostr_group_id).map_err(|_| SessionError::Random)?;
        let routing = NostrRoutingV1::new(nostr_group_id, relays.clone())
            .map_err(|error| SessionError::Engine(error))?;
        let routing_bytes = encode_nostr_routing_v1(&routing)
            .map_err(|error| SessionError::Engine(error))?;
        let mut engine = self.engine()?;
        let (group_id, result) = engine
            .create_group(CreateGroupRequest {
                name: name.to_owned(),
                description: String::new(),
                members,
                required_features: Vec::new(),
                app_components: vec![AppComponentData {
                    component_id: NOSTR_ROUTING_COMPONENT_ID,
                    data: routing_bytes,
                }],
                initial_admins: Vec::new(),
            })
            .await
            .map_err(map_engine)?;
        let (welcomes, pending, needs_confirm) = match result {
            SendResult::FoundingGroupCreated { welcomes } => (welcomes, None, false),
            SendResult::GroupCreated { welcomes, pending } => {
                (welcomes, Some(pending.as_u64()), true)
            }
            other => {
                return Err(SessionError::Engine(format!(
                    "group creation returned {other:?}"
                )));
            }
        };
        drop(engine);
        let welcome = welcomes
            .first()
            .cloned()
            .ok_or_else(|| SessionError::Engine("group creation produced no welcome".into()))?;
        let group_hex = hex::encode(group_id.as_slice());
        let route = hex::encode(nostr_group_id);
        if let Some((migration_id, source)) = migration {
            binding.migrations.insert(migration_id.to_owned(), ConversationMigration {
                source_group: source.to_owned(), target_group: group_hex, target_route: route,
                welcome_relays: relays, prepared_at_ms: clock::unix_ms(), committed: false, cancelled: false,
            });
        } else {
            binding.group_id_hex = Some(group_hex);
            binding.nostr_group_hex = Some(route);
            binding.welcome_relays = relays;
        }
        self.storage.set_binding(binding, false).map_err(map_storage)?;
        self.storage
            .put_publication(blank_publication(
                operation_id,
                "welcome",
                hash_text(operation_id),
                group_id.clone(),
                welcome,
                pending,
                needs_confirm,
                welcomes.clone(),
                "not_required",
            ))
            .map_err(map_storage)?;
        self.note_epochs()?;
        let _ = self.storage.bump_revision().map_err(map_storage)?;
        Ok((group_id, welcomes))
    }

    pub fn conversation_profile(&self, group_id: &GroupId) -> Result<Option<ConversationConfig>, SessionError> {
        let group = self.storage.get_group(group_id).map_err(map_storage)?;
        if group.removed || group.disbanded.is_some() {
            return Ok(None);
        }
        if group.required_capabilities.app_components.contains(DEVICE_ROSTER_COMPONENT_ID) {
            return Ok(None);
        }
        // Hydration gates access to committed state after a partial restore.
        self.engine()?.epoch(group_id).map_err(map_engine)?;
        let name = group.name.trim().to_owned();
        let roster = self.storage.committed_roster(group_id).map_err(map_storage)?
            .ok_or_else(|| SessionError::Engine("committed conversation roster is unavailable".into()))?;
        let mode = if name.is_empty() && roster.members.ids().len() == 2 {
            MarmotConversationMode::Direct
        } else {
            MarmotConversationMode::Group
        };
        Ok(Some(ConversationConfig { mode, name }))
    }

    pub fn conversation_membership(&self, group_id: &GroupId) -> Result<Option<usize>, SessionError> {
        let binding = self.binding()?;
        let members = self.member_ids(group_id)?;
        let roster = self.storage.committed_roster(group_id).map_err(map_storage)?
            .ok_or_else(|| SessionError::Engine("committed conversation roster is unavailable".into()))?;
        let accounts = roster.members.ids().iter().map(|member| hex::encode(member.as_slice())).collect::<Vec<_>>();
        let sender = self.public_key_hex();
        if watchdog_core::group_auth::authorize_group_members(&accounts, &sender, &binding.recipient_hex).is_err()
            || watchdog_core::group_auth::authorize_group_members(&members, &sender, &binding.recipient_hex).is_err() {
            return Ok(None);
        }
        Ok(Some(members.iter().filter(|member| *member == &binding.recipient_hex).count()))
    }

    pub fn reusable_conversation(&self, config: &ConversationConfig, excluding: Option<&str>) -> Result<Option<GroupId>, SessionError> {
        let mut candidates = Vec::new();
        for id in self.storage.list_groups().map_err(map_storage)? {
            let group = hex::encode(id.as_slice());
            if excluding == Some(group.as_str()) || self.conversation_profile(&id)?.as_ref() != Some(config) || self.conversation_membership(&id)?.is_none() {
                continue;
            }
            // A locally created conversation must retain its exact Welcome. A
            // separately joined group needs independent admission evidence.
            let Some(welcome) = self.storage.welcome_publication_for_group(&group).map_err(map_storage)? else {
                return Err(SessionError::Engine("existing conversation admission is unknown".into()));
            };
            candidates.push((welcome.started_at_ms, group, id));
        }
        // Prefer the most recently created matching local conversation.
        candidates.sort_unstable_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        Ok(candidates.pop().map(|(_, _, id)| id))
    }

    pub fn conversation_route(&self, id: &GroupId) -> Result<(String, Vec<String>), SessionError> {
        let engine = self.engine()?;
        let bytes = engine.app_component(id, NOSTR_ROUTING_COMPONENT_ID).map_err(map_engine)?
            .ok_or_else(|| SessionError::Engine("conversation routing is unavailable".into()))?;
        let routing = decode_nostr_routing_v1(&bytes).map_err(SessionError::Engine)?;
        Ok((hex::encode(routing.nostr_group_id), routing.relays))
    }

    pub async fn join_welcome(&self, welcome: TransportMessage) -> Result<(), SessionError> {
        let mut engine = self.engine()?;
        let _joined = engine.join_welcome(welcome).await.map_err(map_engine)?;
        self.note_epochs()?;
        let _ = self.storage.bump_revision().map_err(map_storage)?;
        Ok(())
    }

    pub async fn ingest_event(&self, event: serde_json::Value) -> Result<Vec<String>, SessionError> {
        let parsed: transport_nostr_peeler::NostrTransportEvent = serde_json::from_value(event)
            .map_err(|error| SessionError::Engine(error.to_string()))?;
        let message = parsed
            .to_transport_message()
            .map_err(|error| SessionError::Engine(error.to_string()))?;
        self.ingest(message).await
    }

    pub async fn ingest(&self, message: TransportMessage) -> Result<Vec<String>, SessionError> {
        let mut engine = self.engine()?;
        let prior = engine.drain_events();
        engine.ingest(message).await.map_err(map_engine)?;
        let events = engine.drain_events();
        drop(engine);
        self.record_group_events(prior)?;
        let chats = self.record_group_events(events)?;
        self.note_epochs()?;
        let _ = self.storage.bump_revision().map_err(map_storage)?;
        Ok(chats)
    }

    fn record_group_events(&self, events: Vec<GroupEvent>) -> Result<Vec<String>, SessionError> {
        let ids = application_event_ids(&events);
        let mut chats = Vec::new();
        for event in events {
            match event {
                GroupEvent::GroupMemberLeavesRemoved {
                    group_id, leaves, ..
                } => {
                    let group_hex = hex::encode(group_id.as_slice());
                    for leaf in leaves {
                        self.storage
                            .retire_leaf(
                                &group_hex,
                                &hex::encode(leaf.member.as_slice()),
                                leaf.leaf_index,
                            )
                            .map_err(map_storage)?;
                    }
                }
                GroupEvent::MessageReceived {
                    payload,
                    group_id,
                    sender_leaf_index,
                    sender,
                    epoch,
                    ..
                } => {
                    let sender_hex = hex::encode(sender.as_slice());
                    if let Some(leaf) = sender_leaf_index {
                        self.storage
                            .observe_leaf(
                                &hex::encode(group_id.as_slice()),
                                &sender_hex,
                                leaf,
                                epoch.0,
                            )
                            .map_err(map_storage)?;
                    }
                    if let Ok(app) = MarmotAppEvent::decode(&payload) {
                        if app.kind == MARMOT_APP_EVENT_KIND_CHAT {
                            chats.push(app.content.clone());
                        }
                        if matches!(app.kind, 447 | 448 | 449) {
                            self.observe_gossip(
                                &group_id,
                                app.kind,
                                &app.content,
                                sender_leaf_index,
                                &sender_hex,
                                epoch,
                            )?;
                        }
                    }
                }
                _ => {}
            }
        }
        self.storage
            .delete_pending_application_events(&ids)
            .map_err(map_storage)?;
        Ok(chats)
    }

    /// Encrypt one chat alert. The same alert id and text returns the original
    /// ciphertext. A different text for that id fails closed.
    pub async fn send_chat(
        &self,
        alert_id: &str,
        group_id: &GroupId,
        text: &str,
    ) -> Result<TransportMessage, SessionError> {
        let payload_sha256 = hash_text(text);
        if let Some(retired) = self.storage.tombstone(alert_id).map_err(map_storage)? {
            if retired.payload_sha256 != payload_sha256
                || retired.group_id != *group_id
                || retired.operation_kind != "chat"
            {
                return Err(SessionError::OperationConflict {
                    operation_id: alert_id.to_owned(),
                });
            }
            return Err(SessionError::Retired(alert_id.to_owned()));
        }
        if let Some(existing) = self.storage.publication(alert_id).map_err(map_storage)? {
            if existing.payload_sha256 != payload_sha256 {
                return Err(SessionError::AlertConflict {
                    alert_id: alert_id.to_owned(),
                });
            }
            if existing.group_id != *group_id || existing.operation_kind != "chat" {
                return Err(SessionError::OperationConflict {
                    operation_id: alert_id.to_owned(),
                });
            }
            return Ok(existing.message);
        }
        let binding = self.binding()?;
        if binding.recipient_hex.len() != 64 {
            return Err(SessionError::RecipientAbsent);
        }
        let mut engine = self.engine()?;
        let allowed = authorized_members(&self.public_key_hex(), &binding);
        let app = MarmotAppEvent::new(
            self.public_key_hex(),
            unix_now(),
            MARMOT_APP_EVENT_KIND_CHAT,
            Vec::new(),
            text,
        );
        let payload = app.encode().map_err(|error| SessionError::Engine(error.to_string()))?;
        let intent = |engine: &Engine<MemoryMdkStorage>| {
            let members = engine.members(group_id).map_err(map_engine)?;
            if !members.iter().any(|member| member_hex(member) == binding.recipient_hex) {
                return Err(SessionError::RecipientAbsent);
            }
            if members.iter().any(|member| !allowed.iter().any(|id| id == &member.id)) {
                return Err(SessionError::UnauthorizedMember);
            }
            let pin = engine.epoch_pin(group_id).map_err(map_engine)?;
            Ok(SendIntent::AppMessage {
                group_id: group_id.clone(),
                payload: payload.clone(),
                expected_epoch: Some(pin),
                only_to_members: Some(allowed.clone()),
            })
        };
        let result = engine.send(intent(&engine)?).await;
        // MDK may fold a retained commit or select a different branch in send's
        // preflight. This specific refusal guarantees that encryption never
        // started. Reauthorize and pin the new branch in the same engine once,
        // while it still holds the convergence progress.
        let result = match result {
            Err(cgka_traits::EngineError::AppMessageEpochMismatch { .. }) => {
                engine.send(intent(&engine)?).await
            }
            result => result,
        }.map_err(|error| {
            use cgka_traits::EngineError;
            match error {
                EngineError::AppMessageEpochUnsettled { .. } => SessionError::EpochUnsettled,
                EngineError::AppMessageEpochMismatch { .. } => SessionError::EpochChanged,
                EngineError::AppMessageNewMembers => SessionError::UnauthorizedMember,
                EngineError::GroupUnrecoverableRepairRequired { .. } => SessionError::EpochRepairRequired,
                EngineError::InvalidTransition(ref transition) if transition.from == "RestoredEpoch" => {
                    SessionError::EpochRepairRequired
                }
                other => map_engine(other),
            }
        })?;
        let SendResult::ApplicationMessage { msg, .. } = result else {
            return Err(SessionError::Engine(format!(
                "chat send returned {result:?}"
            )));
        };
        let events = engine.drain_events();
        drop(engine);
        // A send's convergence pass can deliver previously retained token
        // updates and member removals. Apply them before preparing a trigger.
        self.record_group_events(events)?;
        self.storage
            .put_publication(blank_publication(
                alert_id,
                "chat",
                payload_sha256,
                group_id.clone(),
                msg.clone(),
                None,
                false,
                Vec::new(),
                "not_attempted",
            ))
            .map_err(map_storage)?;
        self.note_epochs()?;
        let _ = self.storage.bump_revision().map_err(map_storage)?;
        Ok(msg)
    }

    pub async fn self_update(
        &self,
        operation_id: &str,
        group_id: &GroupId,
    ) -> Result<(TransportMessage, u64), SessionError> {
        let payload_sha256 = hash_text(operation_id);
        if let Some(existing) = self.storage.publication(operation_id).map_err(map_storage)? {
            if existing.group_id != *group_id || existing.operation_kind != "self_update" {
                return Err(SessionError::OperationConflict {
                    operation_id: operation_id.to_owned(),
                });
            }
            let pending = existing.pending_ref.ok_or_else(|| {
                SessionError::Engine("stored update has no pending reference".into())
            })?;
            return Ok((existing.message, pending));
        }
        let mut engine = self.engine()?;
        let result = engine
            .send(SendIntent::SelfUpdate {
                group_id: group_id.clone(),
            })
            .await
            .map_err(map_engine)?;
        let SendResult::GroupEvolution {
            msg,
            pending,
            welcomes,
        } = result
        else {
            return Err(SessionError::Engine(format!(
                "self-update returned {result:?}"
            )));
        };
        if !welcomes.is_empty() {
            return Err(SessionError::Engine(
                "self-update produced unexpected welcomes".into(),
            ));
        }
        self.storage
            .put_publication(blank_publication(
                operation_id,
                "self_update",
                payload_sha256,
                group_id.clone(),
                msg.clone(),
                Some(pending.as_u64()),
                true,
                Vec::new(),
                "not_required",
            ))
            .map_err(map_storage)?;
        self.note_epochs()?;
        let _ = self.storage.bump_revision().map_err(map_storage)?;
        Ok((msg, pending.as_u64()))
    }

    pub async fn confirm(&self, operation_id: &str) -> Result<(), SessionError> {
        let Some(mut existing) = self.storage.publication(operation_id).map_err(map_storage)? else {
            return Err(SessionError::MissingPublication(operation_id.to_owned()));
        };
        if existing.confirmed {
            return Ok(());
        }
        let stored_pending = existing.pending_ref.ok_or_else(|| {
            SessionError::Engine("publication has no pending reference".into())
        })?;
        let mut engine = self.engine()?;
        // A restarted engine restores a staged evolution under a new pending
        // reference and queues the original ciphertext on the auto-publish
        // buffer. Confirm that reference. The ciphertext does not change.
        let pending = engine
            .drain_auto_publish()
            .into_iter()
            .find(|item| item.msg == existing.message)
            .map(|item| item.pending.as_u64())
            .unwrap_or(stored_pending);
        engine
            .confirm_published(PendingStateRef::new(pending))
            .await
            .map_err(map_engine)?;
        existing.pending_ref = Some(pending);
        existing.confirmed = true;
        if existing.message_phase != "relay_accepted" {
            existing.message_reconcile_attempts = existing.message_reconcile_attempts.saturating_add(1);
        }
        existing.message_phase = "relay_accepted".into();
        existing.updated_at_ms = clock::unix_ms();
        self.storage.put_publication(existing).map_err(map_storage)?;
        self.note_epochs()?;
        let _ = self.storage.bump_revision().map_err(map_storage)?;
        Ok(())
    }

    pub fn signed_key_package_event(
        &self,
        package: &KeyPackage,
    ) -> Result<serde_json::Value, SessionError> {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        use nostr::event::FinalizeEvent;
        use nostr::prelude::{EventBuilder, Kind, Tag, Timestamp};
        let digest = hex::encode(sha2::Sha256::digest(&package.bytes));
        let event = EventBuilder::new(Kind::Custom(30443), STANDARD.encode(&package.bytes))
            .tags([
                Tag::custom("d", ["watchdog".to_owned()]),
                Tag::custom("client", ["nostr-watchdog".to_owned()]),
                Tag::custom("mls_protocol_version", ["1.0".to_owned()]),
                Tag::custom("i", [digest]),
            ])
            .custom_created_at(Timestamp::from_secs(unix_now()))
            .finalize(&self.keys)
            .map_err(|error| SessionError::Engine(error.to_string()))?;
        serde_json::to_value(&event).map_err(|error| SessionError::Engine(error.to_string()))
    }

    pub fn encoded_package_hex(event: &serde_json::Value) -> Result<String, SessionError> {
        use base64::Engine as _;
        let content = event.get("content").and_then(|value| value.as_str()).unwrap_or("");
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(content)
            .map_err(|error| SessionError::Engine(error.to_string()))?;
        Ok(hex::encode(bytes))
    }

    /// Accept a relay key-package event only when it is signed by the configured recipient.
    pub fn key_package_from_relay_event(
        value: &serde_json::Value,
        recipient_hex: &str,
    ) -> Result<KeyPackage, SessionError> {
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        let event: nostr::event::Event = serde_json::from_value(value.clone())
            .map_err(|error| SessionError::Engine(error.to_string()))?;
        if event.kind != nostr::event::Kind::Custom(30443) {
            return Err(SessionError::Engine(
                "key package kind is not 30443".into(),
            ));
        }
        if hex::encode(event.pubkey.to_bytes()) != recipient_hex.to_ascii_lowercase() {
            return Err(SessionError::Engine(
                "key package belongs to a different account".into(),
            ));
        }
        event
            .verify()
            .map_err(|error| SessionError::Engine(error.to_string()))?;
        let bytes = STANDARD
            .decode(event.content.as_str())
            .map_err(|error| SessionError::Engine(error.to_string()))?;
        let mut package = KeyPackage::new(bytes).with_protocol_profile(ProtocolProfile::Current);
        package.source = Some(cgka_traits::KeyPackageSource {
            event_id: cgka_traits::MessageId::new(event.id.to_bytes().to_vec()),
        });
        Ok(package)
    }

    /// Select current device slots belonging to a single authorized account.
    /// The relay envelope and the embedded MDK credential must agree.
    pub fn recipient_key_packages(events: &[serde_json::Value], recipient: &str) -> Vec<KeyPackage> {
        use cgka_engine::key_package::key_package_metadata;
        use std::collections::BTreeSet;

        let mut events = events.iter().filter_map(|value| {
            let event: nostr::event::Event = serde_json::from_value(value.clone()).ok()?;
            (event.pubkey.to_hex() == recipient && event.verify().is_ok()).then_some((event, value))
        }).collect::<Vec<_>>();
        let now = unix_now();
        events.retain(|(event, _)| event.created_at.as_secs() <= now.saturating_add(60));
        events.sort_by(|(a, _), (b, _)| b.created_at.cmp(&a.created_at).then_with(|| a.id.cmp(&b.id)));

        let mut slots = BTreeSet::new();
        let mut candidates = Vec::new();
        for (event, value) in &events {
            if event.kind != nostr::event::Kind::Custom(30443) {
                continue;
            }
            let slot = value["tags"].as_array().and_then(|tags| tags.iter()
                .find(|tag| tag[0] == "d")).and_then(|tag| tag[1].as_str()).unwrap_or_default();
            if !slots.insert(slot) {
                continue;
            }
            let address = format!("30443:{recipient}:{slot}");
            let id = event.id.to_hex();
            let deleted = events.iter().any(|(deletion, value)| {
                deletion.kind == nostr::event::Kind::EventDeletion
                    && deletion.created_at >= event.created_at
                    && value["tags"].as_array().is_some_and(|tags| tags.iter()
                        .any(|tag| (tag[0] == "a" && tag[1] == address) || (tag[0] == "e" && tag[1] == id)))
            });
            if deleted {
                continue;
            }
            let Ok(package) = Self::key_package_from_relay_event(value, recipient) else { continue; };
            let Ok(metadata) = key_package_metadata(&package) else { continue; };
            if metadata.credential_identity_hex != recipient || metadata.not_before > now || now >= metadata.not_after {
                continue;
            }
            candidates.push((package, metadata, event.created_at.as_secs()));
        }
        candidates.sort_by(|(_, a, a_time), (_, b, b_time)| a.last_resort.cmp(&b.last_resort)
            .then_with(|| b_time.cmp(a_time)).then_with(|| a.key_package_ref_hex.cmp(&b.key_package_ref_hex)));
        const FRESHNESS_SECONDS: u64 = 30 * 24 * 60 * 60;
        let fresh = |stamp: u64| stamp.saturating_add(FRESHNESS_SECONDS) >= now;
        let has_fresh = candidates.iter().any(|(_, _, stamp)| fresh(*stamp));
        let mut signature_keys = BTreeSet::new();
        candidates.into_iter()
            .filter(|(_, meta, stamp)| (!has_fresh || fresh(*stamp)) && signature_keys.insert(meta.leaf_signature_key.clone()))
            .take(if has_fresh { 5 } else { 1 })
            .map(|(package, _, _)| package)
            .collect()
    }

    pub fn transport_json(message: &TransportMessage) -> Result<serde_json::Value, SessionError> {
        serde_json::from_slice(&message.payload).map_err(|error| SessionError::Engine(error.to_string()))
    }

    pub fn message_id_hex(message: &TransportMessage) -> String {
        hex::encode(message.id.as_slice())
    }

    pub fn member_ids(&self, group_id: &GroupId) -> Result<Vec<String>, SessionError> {
        let engine = self.engine()?;
        Ok(engine
            .members(group_id)
            .map_err(map_engine)?
            .iter()
            .map(member_hex)
            .collect())
    }

    pub fn epoch(&self, group_id: &GroupId) -> Result<u64, SessionError> {
        Ok(self.storage.get_group(group_id).map_err(map_storage)?.epoch.0)
    }

    /// Record relay acceptance without encrypting again.
    ///
    /// Official MDK confirmation runs only after `accepted` and only when the
    /// stored operation still needs it. An ambiguous or failed publication
    /// keeps the original ciphertext.
    pub async fn note_publication(&self, operation_id: &str, accepted: bool) -> Result<(), SessionError> {
        let Some(existing) = self.storage.publication(operation_id).map_err(map_storage)? else {
            return Err(SessionError::MissingPublication(operation_id.to_owned()));
        };
        if existing.message_phase == "relay_accepted" {
            return Ok(());
        }
        if existing.needs_mdk_confirm {
            if !accepted {
                let mut held = existing;
                held.message_phase = "completion_unknown".into();
                held.unknown_attempts = held.unknown_attempts.saturating_add(1);
                held.updated_at_ms = clock::unix_ms();
                self.storage.put_publication(held).map_err(map_storage)?;
                let _ = self.storage.bump_revision().map_err(map_storage)?;
                return Ok(());
            }
            return self.confirm(operation_id).await;
        }
        let mut held = existing;
        if accepted {
            held.message_phase = "relay_accepted".into();
            held.message_reconcile_attempts = held.message_reconcile_attempts.saturating_add(1);
        } else {
            held.message_phase = "completion_unknown".into();
            held.unknown_attempts = held.unknown_attempts.saturating_add(1);
        }
        held.updated_at_ms = clock::unix_ms();
        self.storage.put_publication(held).map_err(map_storage)?;
        let _ = self.storage.bump_revision().map_err(map_storage)?;
        Ok(())
    }

    /// Attach a push trigger to an already prepared application message.
    /// A second call returns the original trigger bytes.
    pub fn stage_push(&self, alert_id: &str, trigger: &[u8]) -> Result<Vec<u8>, SessionError> {
        let Some(mut existing) = self.storage.publication(alert_id).map_err(map_storage)? else {
            return Err(SessionError::MissingPublication(alert_id.to_owned()));
        };
        if existing.message_phase != "relay_accepted" {
            return Err(SessionError::PushBeforeAcceptance);
        }
        if let Some(stored) = existing.push_trigger.clone() {
            return Ok(stored);
        }
        let message = existing.message.clone();
        existing.push_trigger = Some(trigger.to_vec());
        existing.push_phase = "prepared".into();
        existing.push_published = false;
        existing.updated_at_ms = clock::unix_ms();
        self.storage.put_publication(existing).map_err(map_storage)?;
        let stored = self.storage.publication(alert_id).map_err(map_storage)?;
        if stored.as_ref().and_then(|row| row.push_trigger.clone()).as_deref() != Some(trigger) {
            return Err(SessionError::Engine("push trigger was not stored".into()));
        }
        if stored.unwrap().message != message {
            return Err(SessionError::Engine(
                "push staging changed the application message".into(),
            ));
        }
        Ok(trigger.to_vec())
    }

    /// Replace the stored trigger envelope without counting a publication attempt.
    /// Signed event bytes inside an accepted item are left to the caller.
    pub fn replace_push_envelope(&self, alert_id: &str, trigger: &[u8]) -> Result<(), SessionError> {
        let Some(mut existing) = self.storage.publication(alert_id).map_err(map_storage)? else {
            return Err(SessionError::MissingPublication(alert_id.to_owned()));
        };
        if existing.message_phase != "relay_accepted" {
            return Err(SessionError::PushBeforeAcceptance);
        }
        let message = existing.message.clone();
        existing.push_trigger = Some(trigger.to_vec());
        existing.updated_at_ms = clock::unix_ms();
        self.storage.put_publication(existing).map_err(map_storage)?;
        let stored = self.storage.publication(alert_id).map_err(map_storage)?.unwrap();
        if stored.message != message {
            return Err(SessionError::Engine(
                "push staging changed the application message".into(),
            ));
        }
        Ok(())
    }

    pub fn note_push(
        &self,
        alert_id: &str,
        phase: &str,
        event_id: Option<String>,
    ) -> Result<(), SessionError> {
        let Some(mut existing) = self.storage.publication(alert_id).map_err(map_storage)? else {
            return Err(SessionError::MissingPublication(alert_id.to_owned()));
        };
        if existing.push_phase == "relay_accepted" {
            return Ok(());
        }
        let message = existing.message.clone();
        let message_phase = existing.message_phase.clone();
        if existing.push_phase != phase {
            if phase == "publication_attempted" {
                existing.push_publication_attempts = existing.push_publication_attempts.saturating_add(1);
            }
            if phase == "unobservable" {
                existing.unobservable_attempts = existing.unobservable_attempts.saturating_add(1);
            }
            if phase == "token_unavailable" {
                existing.token_wait_attempts = existing.token_wait_attempts.saturating_add(1);
            }
            if matches!(phase, "relay_accepted" | "rejected" | "unobservable") {
                existing.push_attempts = existing.push_attempts.saturating_add(1);
            }
        }
        existing.push_phase = phase.to_owned();
        existing.push_published = phase == "relay_accepted";
        if event_id.is_some() {
            existing.push_event_id = event_id;
        }
        existing.updated_at_ms = clock::unix_ms();
        self.storage.put_publication(existing).map_err(map_storage)?;
        let stored = self.storage.publication(alert_id).map_err(map_storage)?.unwrap();
        if stored.message != message || stored.message_phase != message_phase {
            return Err(SessionError::Engine(
                "push result changed the application message".into(),
            ));
        }
        Ok(())
    }

    pub fn mark_message_publication(&self, operation_id: &str) -> Result<(), SessionError> {
        let Some(mut existing) = self.storage.publication(operation_id).map_err(map_storage)? else {
            return Err(SessionError::MissingPublication(operation_id.to_owned()));
        };
        existing.message_publication_attempts = existing.message_publication_attempts.saturating_add(1);
        existing.updated_at_ms = clock::unix_ms();
        self.storage.put_publication(existing).map_err(map_storage)?;
        Ok(())
    }

    /// Record a relay result for the exact prepared event. A later failure cannot
    /// downgrade an acceptance, and an unrelated event id is refused.
    pub async fn note_message_outcome(
        &self,
        operation_id: &str,
        outcome: &str,
        event_id: &str,
        destination: &str,
        attempt_id: &str,
        reason: &str,
    ) -> Result<(), SessionError> {
        let Some(mut existing) = self.storage.publication(operation_id).map_err(map_storage)? else {
            return Err(SessionError::MissingPublication(operation_id.to_owned()));
        };
        if !event_matches_publication(&existing, event_id) {
            return Err(SessionError::Engine(
                "acknowledgement does not match the prepared event".into(),
            ));
        }
        if existing
            .publications
            .iter()
            .any(|record| record.event_id == event_id && record.phase == "relay_accepted")
        {
            return Ok(());
        }
        let now = clock::unix_ms();
        let reason = match reason {
            "publication_timeout" => "publication_timeout",
            "relay_disconnected" => "relay_disconnected",
            "relay_rejected" => "relay_rejected",
            _ => "",
        };
        if let Some(record) = existing
            .publications
            .iter_mut()
            .find(|record| record.attempt_id == attempt_id)
        {
            if record.phase == outcome {
                return Ok(());
            }
            record.phase = outcome.to_owned();
            record.destination = destination.to_owned();
            record.reason = reason.to_owned();
            record.finished_at_ms = now;
        } else {
            existing.publications.push(PublicationRecord {
                attempt_id: attempt_id.to_owned(),
                event_id: event_id.to_owned(),
                role: existing.operation_kind.clone(),
                destination: destination.to_owned(),
                phase: outcome.to_owned(),
                server: String::new(),
                reason: reason.to_owned(),
                started_at_ms: now,
                finished_at_ms: now,
            });
        }
        let welcome_ids = existing
            .welcomes
            .iter()
            .filter_map(transport_event_id)
            .collect::<Vec<_>>();
        if existing.operation_kind == "welcome" && !welcome_ids.is_empty() {
            let all_accepted = welcome_ids.iter().all(|id| {
                existing
                    .publications
                    .iter()
                    .any(|record| record.event_id == *id && record.phase == "relay_accepted")
            });
            if all_accepted && existing.message_phase != "relay_accepted" {
                existing.message_phase = "relay_accepted".into();
                existing.message_reconcile_attempts =
                    existing.message_reconcile_attempts.saturating_add(1);
            } else if outcome == "completion_unknown" && existing.message_phase != "relay_accepted" {
                existing.message_phase = "completion_unknown".into();
                existing.unknown_attempts = existing.unknown_attempts.saturating_add(1);
            } else if outcome == "rejected" && existing.message_phase != "relay_accepted" {
                existing.message_phase = "rejected".into();
            }
        } else if existing.message_phase != "relay_accepted" {
            match outcome {
                "relay_accepted" => {
                    existing.message_phase = "relay_accepted".into();
                    existing.message_reconcile_attempts =
                        existing.message_reconcile_attempts.saturating_add(1);
                }
                "rejected" => existing.message_phase = "rejected".into(),
                "completion_unknown" => {
                    existing.message_phase = "completion_unknown".into();
                    existing.unknown_attempts = existing.unknown_attempts.saturating_add(1);
                }
                _ => {
                    return Err(SessionError::Engine(
                        "publication outcome is not recognized".into(),
                    ))
                }
            }
        }
        existing.updated_at_ms = clock::unix_ms();
        let needs_confirm = existing.needs_mdk_confirm && existing.message_phase == "relay_accepted";
        self.storage.put_publication(existing).map_err(map_storage)?;
        if needs_confirm {
            self.confirm(operation_id).await?;
        }
        Ok(())
    }

    /// Persist one network attempt before any socket is opened.
    /// Returns false when that event already has a verified acceptance.
    pub fn begin_network_attempt(
        &self,
        operation_id: &str,
        role: &str,
        attempt_id: &str,
        event_id: &str,
        destination: &str,
    ) -> Result<bool, SessionError> {
        let Some(mut existing) = self.storage.publication(operation_id).map_err(map_storage)? else {
            return Err(SessionError::MissingPublication(operation_id.to_owned()));
        };
        if existing.publications.iter().any(|record| {
            record.event_id == event_id && record.phase == "relay_accepted"
        }) {
            return Ok(false);
        }
        if existing
            .publications
            .iter()
            .any(|record| record.attempt_id == attempt_id)
        {
            return Ok(true);
        }
        let now = clock::unix_ms();
        if role == "push" {
            existing.push_publication_attempts =
                existing.push_publication_attempts.saturating_add(1);
        } else {
            existing.message_publication_attempts =
                existing.message_publication_attempts.saturating_add(1);
        }
        existing.publications.push(PublicationRecord {
            attempt_id: attempt_id.to_owned(),
            event_id: event_id.to_owned(),
            role: role.to_owned(),
            destination: destination.to_owned(),
            phase: "publication_attempted".into(),
            server: String::new(),
            reason: String::new(),
            started_at_ms: now,
            finished_at_ms: 0,
        });
        existing.updated_at_ms = now;
        self.storage.put_publication(existing).map_err(map_storage)?;
        Ok(true)
    }

    pub fn record_trigger_target(
        &self,
        operation_id: &str,
        event_id: &str,
        server: &str,
        phase: &str,
    ) -> Result<(), SessionError> {
        let row = self.storage.publication(operation_id).map_err(map_storage)?
            .ok_or_else(|| SessionError::MissingPublication(operation_id.to_owned()))?;
        if row.publications.iter().any(|record| record.role == "push" && record.event_id == event_id &&
            (phase == "prepared" || record.phase == phase || record.phase == "relay_accepted")) {
            return Ok(());
        }
        let reason = match phase {
            "expired" => "trigger_attempts_exhausted",
            "retired" => "capability_changed",
            _ => "",
        };
        self.note_trigger(operation_id, phase, event_id, "", &format!("target:{phase}:{event_id}"), reason, server)?;
        Ok(())
    }

    /// Record one trigger without hiding another trigger's result.
    pub fn note_trigger(
        &self,
        operation_id: &str,
        outcome: &str,
        event_id: &str,
        destination: &str,
        attempt_id: &str,
        reason: &str,
        server: &str,
    ) -> Result<String, SessionError> {
        let Some(mut existing) = self.storage.publication(operation_id).map_err(map_storage)? else {
            return Err(SessionError::MissingPublication(operation_id.to_owned()));
        };
        let message = existing.message.clone();
        let message_phase = existing.message_phase.clone();
        if existing.publications.iter().any(|record| {
            record.role == "push" && record.event_id == event_id && record.phase == "relay_accepted"
        }) {
            return Ok(aggregate_push(&existing.publications));
        }
        let now = clock::unix_ms();
        let mut count_outcome = true;
        if let Some(record) = existing
            .publications
            .iter_mut()
            .find(|record| record.attempt_id == attempt_id)
        {
            if record.phase == outcome {
                count_outcome = false;
            } else {
                record.phase = outcome.to_owned();
                record.destination = destination.to_owned();
                record.reason = reason.to_owned();
                record.server = server.to_owned();
                record.finished_at_ms = now;
            }
        } else {
            existing.publications.push(PublicationRecord {
                attempt_id: attempt_id.to_owned(),
                event_id: event_id.to_owned(),
                role: "push".into(),
                destination: destination.to_owned(),
                phase: outcome.to_owned(),
                server: server.to_owned(),
                reason: reason.to_owned(),
                started_at_ms: now,
                finished_at_ms: now,
            });
        }
        if count_outcome && outcome == "unobservable" {
            existing.unobservable_attempts = existing.unobservable_attempts.saturating_add(1);
        }
        if count_outcome && matches!(outcome, "relay_accepted" | "rejected" | "unobservable") {
            existing.push_attempts = existing.push_attempts.saturating_add(1);
        }
        if let Some(bytes) = existing.push_trigger.clone() {
            if let Ok(mut value) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                if let Some(items) = value.as_array_mut() {
                    for item in items.iter_mut() {
                        let id = item
                            .pointer("/event/id")
                            .and_then(|entry| entry.as_str())
                            .unwrap_or("");
                        if id == event_id {
                            if let Some(map) = item.as_object_mut() {
                                map.insert(
                                    "phase".into(),
                                    serde_json::Value::String(outcome.to_owned()),
                                );
                            }
                        }
                    }
                }
                if let Ok(encoded) = serde_json::to_vec(&value) {
                    existing.push_trigger = Some(encoded);
                }
            }
        }
        let phase = aggregate_push(&existing.publications);
        existing.push_phase = phase.clone();
        existing.push_published = phase == "relay_accepted";
        existing.push_event_id = existing.publications.iter().find(|record|
            record.role == "push" && record.phase == "relay_accepted"
        ).map(|record| record.event_id.clone());
        existing.updated_at_ms = now;
        self.storage.put_publication(existing).map_err(map_storage)?;
        let stored = self.storage.publication(operation_id).map_err(map_storage)?.unwrap();
        if stored.message != message || stored.message_phase != message_phase {
            return Err(SessionError::Engine(
                "push result changed the application message".into(),
            ));
        }
        Ok(phase)
    }

    pub fn select_push_tokens(&self, group_id: &GroupId) -> Result<Vec<StoredWake>, SessionError> {
        let binding = self.binding()?;
        let leaves = self.active_leaves(group_id)?;
        let sender = self.public_key_hex();

        let group_hex = hex::encode(group_id.as_slice());
        let observed = self.storage.observed_leaves().map_err(map_storage)?;
        let mut selected = Vec::new();
        for wake in self.storage.wakes().map_err(map_storage)? {
            if wake.removed
                || wake.leaf_retired
                || wake.group_id_hex != group_hex
                || wake.member_id_hex == sender
            {
                continue;
            }
            if binding.recipient_hex != wake.member_id_hex {
                continue;
            }
            if !leaves
                .iter()
                .any(|(member, leaf)| member == &wake.member_id_hex && *leaf == wake.leaf_index)
            {
                continue;
            }
            if observed.iter().any(|leaf| {
                leaf.removed
                    && leaf.group_id_hex == group_hex
                    && leaf.member_id_hex == wake.member_id_hex
                    && leaf.leaf_index == wake.leaf_index
            }) {
                continue;
            }
            selected.push(wake);
        }
        Ok(selected)
    }

    pub fn note_token_wait(&self, alert_id: &str) -> Result<(), SessionError> {
        let Some(mut existing) = self.storage.publication(alert_id).map_err(map_storage)? else {
            return Err(SessionError::MissingPublication(alert_id.to_owned()));
        };
        if existing.push_phase == "relay_accepted" {
            return Ok(());
        }
        existing.token_wait_attempts = existing.token_wait_attempts.saturating_add(1);
        if !existing
            .publications
            .iter()
            .any(|record| record.role == "push" && record.phase == "relay_accepted")
        {
            existing.push_phase = "token_unavailable".into();
        }
        existing.updated_at_ms = clock::unix_ms();
        self.storage.put_publication(existing).map_err(map_storage)?;
        Ok(())
    }

    fn observe_gossip(
        &self,
        group_id: &GroupId,
        kind: u64,
        content: &str,
        sender_leaf: Option<u32>,
        sender_hex: &str,
        epoch: EpochId,
    ) -> Result<(), SessionError> {
        let group_hex = hex::encode(group_id.as_slice());
        let records = push::records_from_gossip(kind, &group_hex, content)
            .map_err(|error| SessionError::Engine(error))?;
        let leaves = self.active_leaves(group_id)?;
        let newest_epoch = self.storage.get_group(group_id).map_err(map_storage)?.epoch;
        let previous = self.storage.wakes().map_err(map_storage)?;
        let mut directory = directory_from_wakes(&previous);
        for record in records {
            if record.member_id_hex == self.public_key_hex() {
                continue;
            }
            let retired_version = previous
                .iter()
                .find(|wake| wake.leaf_retired && same_wake_slot(wake, &record));
            if let Some(retired) = retired_version {
                // Only a newer proof announced directly by the owner from this
                // canonical leaf can authorize a replacement after retirement.
                if !record.removed
                    && (record.owner_ts <= retired.owner_ts
                        || epoch != newest_epoch
                        || record.member_id_hex != sender_hex
                        || Some(record.leaf_index) != sender_leaf)
                {
                    continue;
                }
            }
            let _ = directory.admit(record, &leaves);
        }
        self.storage
            .put_wakes(wakes_from_directory(&directory, &previous))
            .map_err(map_storage)?;
        Ok(())
    }

    fn active_leaves(&self, group_id: &GroupId) -> Result<Vec<(String, u32)>, SessionError> {
        let engine = self.engine()?;
        let membership = engine.canonical_group_membership(group_id).map_err(map_engine)?;
        if !membership.local_leaf_active {
            return Ok(Vec::new());
        }
        Ok(membership.member_leaves.into_iter()
            .map(|leaf| (hex::encode(leaf.member.as_slice()), leaf.leaf_index))
            .collect())
    }

    pub fn onboarding_view(&self) -> Result<serde_json::Value, SessionError> {
        let binding = self.binding()?;
        self.conversation_onboarding_view(binding.group_id_hex.as_deref().unwrap_or_default())
    }

    pub fn conversation_onboarding_view(&self, group_hex: &str) -> Result<serde_json::Value, SessionError> {
        let binding = self.binding()?;
        let welcome = self.storage.welcome_publication_for_group(group_hex).map_err(map_storage)?;
        let recipient_seen = self
            .storage
            .observed_leaves()
            .map_err(map_storage)?
            .iter()
            .any(|leaf| {
                !leaf.removed
                    && leaf.member_id_hex == binding.recipient_hex
                    && leaf.group_id_hex == group_hex
            });
        let welcome_accepted = welcome
            .as_ref()
            .map(|row| row.message_phase == "relay_accepted")
            .unwrap_or(false);
        let welcome_prepared = welcome.is_some();
        let group_persisted = !group_hex.is_empty();
        let ready = welcome_accepted && recipient_seen;
        let completion = if ready {
            "ready"
        } else if welcome_prepared && !welcome_accepted {
            "pending"
        } else if group_persisted {
            "unknown"
        } else {
            "not_started"
        };
        Ok(serde_json::json!({
            "accountInitialized": !binding.project_id.is_empty(),
            "recipientDiscovered": binding.recipient_hex.len() == 64,
            "groupAdmitted": welcome_prepared,
            "groupPersisted": group_persisted,
            "welcomePrepared": welcome_prepared,
            "welcomePublicationPending": welcome_prepared && !welcome_accepted,
            "welcomeAccepted": welcome_accepted,
            "recipientParticipationObserved": recipient_seen,
            "conversationReady": ready,
            "completion": completion,
            "welcomeOperationId": welcome.as_ref().map(|row| row.alert_id.clone()),
        }))
    }

    pub fn project_operation(&self, operation_id: &str) -> Result<serde_json::Value, SessionError> {
        let Some(row) = self.storage.publication(operation_id).map_err(map_storage)? else {
            let Some(stone) = self.storage.tombstone(operation_id).map_err(map_storage)? else {
                return Err(SessionError::MissingPublication(operation_id.to_owned()));
            };
            let project_id = self.binding().map(|binding| binding.project_id).unwrap_or_default();
            return Ok(serde_json::json!({
                "projectId": project_id,
                "operationId": operation_id,
                "messagePhase": stone.message_phase,
                "messageState": stone.message_phase,
                "messageEventId": stone.message_event_id,
                "pushPhase": stone.push_phase,
                "pushState": stone.push_phase,
                "pushEventId": stone.push_event_id,
                "evidence": "retired",
                "error": null,
                "settled": true,
                "disposition": "settled",
                "retryAfterMs": 0,
                "retryAtMs": 0,
                "reconcileAfterMs": 0,
                "phoneDelivery": false,
                "resubmittable": false,
                "pushRetryable": false,
                "startedAtMs": stone.started_at_ms,
                "updatedAtMs": stone.updated_at_ms,
            }));
        };
        let error = push_error(&row);
        let push_retryable = row.terminal_push_records().is_none();
        let settled = row.settled();
        let retry_after = if settled { 0 } else { 15_000 };
        let mut body = publication_counters(&row);
        let map = body.as_object_mut().expect("counters");
        let project_id = self.binding().map(|binding| binding.project_id).unwrap_or_default();
        map.insert("projectId".into(), serde_json::json!(project_id));
        map.insert("operationId".into(), serde_json::json!(operation_id));
        map.insert("messagePhase".into(), serde_json::json!(row.message_phase));
        map.insert("messageState".into(), serde_json::json!(row.message_phase));
        map.insert(
            "messageEventId".into(),
            serde_json::json!(Self::message_id_hex(&row.message)),
        );
        map.insert("pushPhase".into(), serde_json::json!(row.push_phase));
        map.insert("pushState".into(), serde_json::json!(row.push_phase));
        map.insert("pushEventId".into(), serde_json::json!(row.push_event_id));
        map.insert("triggers".into(), trigger_evidence(&row));
        map.insert("targets".into(), target_evidence(&row));
        let has_accepted_push = row.publications.iter().any(|record| record.role == "push" && record.phase == "relay_accepted");
        let evidence = if has_accepted_push && row.push_phase != "relay_accepted" {
            "partial_push"
        } else if row.message_phase == "relay_accepted" {
            "relay_acknowledgement"
        } else {
            "not_observed"
        };
        map.insert("evidence".into(), serde_json::json!(evidence));
        map.insert("error".into(), serde_json::json!(error));
        if let Some(failure) = publication_failure(&row) {
            map.insert("failure".into(), serde_json::json!(failure));
        }
        map.insert("settled".into(), serde_json::json!(settled));
        map.insert(
            "disposition".into(),
            serde_json::json!(if settled { "settled" } else { "reconcile" }),
        );
        map.insert("retryAfterMs".into(), serde_json::json!(retry_after));
        map.insert("retryAtMs".into(), serde_json::json!(retry_after));
        map.insert("reconcileAfterMs".into(), serde_json::json!(retry_after));
        map.insert("phoneDelivery".into(), serde_json::json!(false));
        map.insert("pushRetryable".into(), serde_json::json!(push_retryable));
        map.insert("ok".into(), serde_json::json!(true));
        Ok(body)
    }

    pub async fn ensure_key_package_event(&self) -> Result<serde_json::Value, SessionError> {
        if let Some(existing) = self.storage.publication("key-package").map_err(map_storage)? {
            if existing.operation_kind == "key_package" {
                if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&existing.message.payload) {
                    return Ok(value);
                }
            }
        }
        let package = self.fresh_key_package().await?;
        let event = self.signed_key_package_event(&package)?;
        let payload = serde_json::to_vec(&event).map_err(|error| SessionError::Engine(error.to_string()))?;
        let message = cgka_traits::TransportMessage {
            id: cgka_traits::MessageId::new(vec![1, 2, 3, 4]),
            payload,
            timestamp: cgka_traits::Timestamp(unix_now()),
            causal_deps: Vec::new(),
            source: cgka_traits::TransportSource("nostr".into()),
            envelope: cgka_traits::TransportEnvelope::GroupMessage {
                transport_group_id: vec![0],
            },
        };
        self.storage
            .put_publication(blank_publication(
                "key-package",
                "key_package",
                hash_text("key-package"),
                GroupId::new(vec![0; 16]),
                message,
                None,
                false,
                Vec::new(),
                "not_required",
            ))
            .map_err(map_storage)?;
        Ok(event)
    }

    pub fn note_sync_page(
        &self,
        stream: &str,
        events: &[(u64, String)],
        page_limit: usize,
        complete: bool,
    ) -> Result<(), SessionError> {
        let cursors = self.storage.sync_cursors().map_err(map_storage)?;
        let existing = cursors.iter().find(|cursor| cursor.stream == stream);
        let mut since = existing.map(|cursor| cursor.since).unwrap_or(0);
        let mut until = existing.and_then(|cursor| cursor.until);
        let mut caught_up = existing.map(|cursor| cursor.caught_up).unwrap_or(false);
        let mut boundary = existing
            .map(|cursor| cursor.boundary_ids.clone())
            .unwrap_or_default();
        if !complete {
            caught_up = false;
            if let Some(oldest) = events.iter().map(|(created, _)| *created).min() {
                until = Some(oldest);
            }
        } else if events.len() >= page_limit && !events.is_empty() {
            let oldest = events.iter().map(|(created, _)| *created).min().unwrap_or(0);
            let at_oldest = events.iter().filter(|(created, _)| *created == oldest).count();
            if at_oldest < page_limit {
                until = Some(oldest.saturating_sub(1));
                boundary.clear();
            } else {
                until = Some(oldest);
                boundary = events
                    .iter()
                    .filter(|(created, _)| *created == oldest)
                    .map(|(_, id)| id.clone())
                    .collect();
            }
            caught_up = false;
        } else if let Some(newest) = events.iter().map(|(created, _)| *created).max() {
            since = newest.max(since);
            until = None;
            boundary.clear();
            caught_up = true;
        } else {
            until = None;
            boundary.clear();
            caught_up = true;
        }
        self.storage
            .put_sync_cursor(mdk_do_storage::SyncCursor {
                stream: stream.to_owned(),
                since,
                until,
                caught_up,
                updated_at_ms: clock::unix_ms(),
                boundary_ids: boundary,
            })
            .map_err(map_storage)?;
        Ok(())
    }

    /// Record a notification server that has authorized devices and no usable inbox.
    /// This is not a publication attempt.
    pub fn note_destination_gap(&self, operation_id: &str, server: &str) -> Result<(), SessionError> {
        self.write_gap(operation_id, server, "unobservable", "push_unobservable")
    }

    /// Drop a destination gap once a real trigger exists for that server.
    pub fn retire_destination_gap(&self, operation_id: &str, server: &str) -> Result<(), SessionError> {
        self.write_gap(operation_id, server, "retired", "destination_resolved")
    }

    fn write_gap(
        &self,
        operation_id: &str,
        server: &str,
        phase: &str,
        reason: &str,
    ) -> Result<(), SessionError> {
        let Some(mut existing) = self.storage.publication(operation_id).map_err(map_storage)? else {
            return Err(SessionError::MissingPublication(operation_id.to_owned()));
        };
        let event_id = format!("gap:{server}");
        let now = clock::unix_ms();
        if let Some(record) = existing
            .publications
            .iter_mut()
            .find(|record| record.role == "push" && record.event_id == event_id)
        {
            if record.phase == "relay_accepted" {
                return Ok(());
            }
            record.phase = phase.to_owned();
            record.reason = reason.to_owned();
            record.server = server.to_owned();
            record.finished_at_ms = now;
        } else if phase != "retired" {
            existing.publications.push(PublicationRecord {
                attempt_id: event_id.clone(),
                event_id,
                role: "push".into(),
                destination: String::new(),
                phase: phase.to_owned(),
                server: server.to_owned(),
                reason: reason.to_owned(),
                started_at_ms: now,
                finished_at_ms: now,
            });
        }
        let aggregate = aggregate_push(&existing.publications);
        if aggregate != "not_attempted" {
            existing.push_phase = aggregate;
            existing.push_published = existing.push_phase == "relay_accepted";
        }
        existing.updated_at_ms = now;
        self.storage.put_publication(existing).map_err(map_storage)?;
        Ok(())
    }

    fn bind(storage: MemoryMdkStorage, secret: [u8; 32]) -> Result<Self, SessionError> {
        let keys = Keys::new(
            SecretKey::from_slice(&secret).map_err(|error| SessionError::Engine(error.to_string()))?,
        );
        let proof = ProofSigner::new(&secret)?;
        if proof.public_bytes() != keys.public_key().to_bytes() {
            return Err(SessionError::IdentityMismatch);
        }
        storage.set_account_secret(&secret).map_err(map_storage)?;
        storage
            .put_periodic_maintenance_policy(PeriodicMaintenancePolicy::Disabled)
            .map_err(map_storage)?;
        Ok(Self {
            storage,
            keys,
            proof: Arc::new(proof),
            committed_plain_bytes: None,
        })
    }

    fn engine(&self) -> Result<Engine<MemoryMdkStorage>, SessionError> {
        let mut engine = EngineBuilder::new(self.storage.clone())
            .identity(self.keys.public_key().to_bytes().to_vec())
            .account_identity_proof_signer(self.proof.clone())
            .feature_registry(FeatureRegistry::new())
            .supported_app_components(supported_components())
            .protocol_profile(ProtocolProfile::Current)
            .peeler(Box::new(
                NostrMlsPeeler::new().with_welcome_signer(self.keys.clone()),
            ))
            .maintenance_sources(Arc::new(clock::PortableWallClock), Arc::new(clock::PortableRandom))
            .monotonic_clock(Arc::new(clock::PortableMonotonic::new()))
            .convergence_clock(Arc::new(clock::PortableConvergence::new()))
            .build()
            .map_err(map_engine)?;
        engine.hydrate_all_stored_groups().map_err(map_engine)?;
        Ok(engine)
    }

    fn note_epochs(&self) -> Result<(), SessionError> {
        for group_id in self.storage.list_groups().map_err(map_storage)? {
            let epoch = self.storage.get_group(&group_id).map_err(map_storage)?.epoch.0;
            self.storage.note_epoch(&group_id, epoch).map_err(map_storage)?;
        }
        Ok(())
    }
}

struct ProofSigner {
    key: SigningKey,
}

impl ProofSigner {
    fn new(secret: &[u8; 32]) -> Result<Self, SessionError> {
        let key = SigningKey::from_slice(secret)
            .map_err(|error| SessionError::Engine(error.to_string()))?;
        Ok(Self { key })
    }

    fn public_bytes(&self) -> [u8; 32] {
        self.key.verifying_key().to_bytes().into()
    }
}

impl AccountIdentityProofSigner for ProofSigner {
    fn sign_account_identity_proof(
        &self,
        request: &AccountIdentityProofRequest,
    ) -> Result<[u8; 64], String> {
        if self.key.verifying_key().to_bytes().as_slice() != request.account_identity.as_slice() {
            return Err("account identity does not match the Nostr key".into());
        }
        let signature = self
            .key
            .sign_prehash(&request.proof_event_id()?)
            .map_err(|error| error.to_string())?;
        Ok(signature.to_bytes())
    }
}

fn supported_components() -> Vec<cgka_traits::app_components::AppComponentId> {
    let mut components = default_group_components();
    components.insert(NOSTR_ROUTING_COMPONENT_ID);
    components.into_iter().collect()
}

fn application_event_ids(events: &[GroupEvent]) -> Vec<cgka_traits::MessageId> {
    events
        .iter()
        .filter_map(|event| match event {
            GroupEvent::MessageReceived { message_id, .. } => Some(message_id.clone()),
            GroupEvent::GroupJoined { via_welcome, .. } => Some(via_welcome.clone()),
            _ => None,
        })
        .collect()
}

fn hash_text(text: &str) -> [u8; 32] {
    Sha256::digest(text.as_bytes()).into()
}

fn unix_now() -> u64 {
    clock::unix_secs()
}

fn event_matches_publication(row: &PreparedPublication, event_id: &str) -> bool {
    transport_event_id(&row.message).as_deref() == Some(event_id)
        || row
            .welcomes
            .iter()
            .any(|welcome| transport_event_id(welcome).as_deref() == Some(event_id))
}

fn transport_event_id(message: &TransportMessage) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(&message.payload).ok()?;
    value
        .get("id")
        .and_then(|item| item.as_str())
        .map(str::to_owned)
}

fn directory_from_wakes(wakes: &[StoredWake]) -> push::PushDirectory {
    let mut directory = push::PushDirectory::default();
    for wake in wakes {
        let Ok(platform) = push::Platform::from_name(&wake.platform) else {
            continue;
        };
        let record = push::TokenRecord {
            group_id_hex: wake.group_id_hex.clone(),
            member_id_hex: wake.member_id_hex.clone(),
            leaf_index: wake.leaf_index,
            platform,
            token_fingerprint: wake.token_fingerprint.clone(),
            server_pubkey_hex: wake.server_pubkey_hex.clone(),
            relay_hint: wake.relay_hint.clone(),
            owner_ts: wake.owner_ts,
            encrypted_token: wake.encrypted_token.clone(),
            owner_sig: wake.owner_sig.clone(),
            removed: wake.removed,
        };
        let leaves = [(record.member_id_hex.clone(), record.leaf_index)];
        let _ = directory.admit(record, &leaves);
    }
    directory
}

fn same_wake_slot(wake: &StoredWake, record: &push::TokenRecord) -> bool {
    wake.group_id_hex == record.group_id_hex
        && wake.member_id_hex == record.member_id_hex
        && wake.leaf_index == record.leaf_index
        && wake.platform == record.platform.name()
        && wake.server_pubkey_hex == record.server_pubkey_hex
}

fn wakes_from_directory(directory: &push::PushDirectory, previous: &[StoredWake]) -> Vec<StoredWake> {
    directory
        .records()
        .iter()
        .map(|record| StoredWake {
            group_id_hex: record.group_id_hex.clone(),
            member_id_hex: record.member_id_hex.clone(),
            leaf_index: record.leaf_index,
            platform: record.platform.name().to_owned(),
            token_fingerprint: record.token_fingerprint.clone(),
            server_pubkey_hex: record.server_pubkey_hex.clone(),
            relay_hint: record.relay_hint.clone(),
            owner_ts: record.owner_ts,
            encrypted_token: record.encrypted_token.clone(),
            owner_sig: record.owner_sig.clone(),
            removed: record.removed,
            leaf_retired: previous.iter().any(|wake| {
                wake.leaf_retired && wake.owner_ts >= record.owner_ts && same_wake_slot(wake, record)
            }),
        })
        .collect()
}

fn target_evidence(row: &PreparedPublication) -> serde_json::Value {
    let mut by_event = std::collections::BTreeMap::<&str, &PublicationRecord>::new();
    for record in row.publications.iter().filter(|record| record.role == "push") {
        let effective = by_event.entry(&record.event_id).or_insert(record);
        if effective.phase != "relay_accepted" {
            *effective = record;
        }
    }
    serde_json::Value::Array(by_event.into_values().map(|record| {
        let retryable = !matches!(record.phase.as_str(), "relay_accepted" | "rejected" | "retired" | "expired")
            && record.reason != "push_unobservable";
        serde_json::json!({
            "eventId": record.event_id,
            "server": record.server,
            "phase": record.phase,
            "reason": record.reason,
            "retryable": retryable,
        })
    }).collect())
}

fn aggregate_push(records: &[PublicationRecord]) -> String {
    let mut by_event: Vec<(String, String)> = Vec::new();
    for record in records.iter().filter(|record| record.role == "push") {
        if let Some(slot) = by_event.iter_mut().find(|(id, _)| id == &record.event_id) {
            if slot.1 != "relay_accepted" {
                slot.1 = record.phase.clone();
            }
        } else {
            by_event.push((record.event_id.clone(), record.phase.clone()));
        }
    }
    if by_event.is_empty() {
        return "not_attempted".into();
    }
    let phases = by_event
        .iter()
        .map(|(_, phase)| phase.as_str())
        .collect::<Vec<_>>();
    if phases.iter().all(|phase| *phase == "relay_accepted") {
        return "relay_accepted".into();
    }
    if phases.iter().any(|phase| *phase == "unobservable") {
        return "unobservable".into();
    }
    if phases
        .iter()
        .any(|phase| *phase == "rejected")
        && phases.iter().all(|phase| *phase == "rejected")
    {
        return "rejected".into();
    }
    if phases.iter().all(|phase| matches!(*phase, "relay_accepted" | "rejected" | "expired" | "retired")) {
        return "terminal_failure".into();
    }
    if phases.iter().any(|phase| {
        matches!(
            *phase,
            "publication_attempted" | "prepared" | "pending" | "rejected" | "token_unavailable"
        )
    }) {
        return "publication_attempted".into();
    }
    "publication_attempted".into()
}

fn trigger_evidence(row: &PreparedPublication) -> serde_json::Value {
    let mut items: Vec<serde_json::Value> = Vec::new();
    let mut seen = Vec::new();
    for record in row.publications.iter().filter(|record| record.role == "push") {
        if seen.iter().any(|id| id == &record.event_id) {
            if let Some(item) = items.iter_mut().find(|item| {
                item.get("eventId").and_then(|value| value.as_str()) == Some(record.event_id.as_str())
            }) {
                if item.get("phase").and_then(|value| value.as_str()) != Some("relay_accepted") {
                    *item = trigger_item(record);
                }
            }
            continue;
        }
        seen.push(record.event_id.clone());
        items.push(trigger_item(record));
    }
    serde_json::Value::Array(items)
}

fn trigger_item(record: &PublicationRecord) -> serde_json::Value {
    serde_json::json!({
        "eventId": record.event_id,
        "phase": record.phase,
        "relay": record.destination,
        "server": record.server,
        "attemptId": record.attempt_id,
        "retryable": !matches!(record.phase.as_str(), "relay_accepted" | "rejected" | "retired" | "expired") && record.reason != "push_unobservable",
    })
}

fn push_error(row: &PreparedPublication) -> Option<String> {
    let mut timeout = false;
    let mut permanent = false;
    for record in row.publications.iter().filter(|record| record.role == "push") {
        if record.phase == "relay_accepted" {
            continue;
        }
        if record.reason == "publication_timeout" {
            timeout = true;
        }
        if record.reason == "push_unobservable" {
            permanent = true;
        }
    }
    if timeout {
        Some("publication_timeout".into())
    } else if permanent {
        Some("push_unobservable".into())
    } else {
        None
    }
}

fn publication_failure(row: &PreparedPublication) -> Option<marmot_failure::Failure> {
    use marmot_failure::{Admission, Code, Failure, Stage};
    let (code, stage) = match row.message_phase.as_str() {
        "rejected" => (Code::RelayPublicationRejected, Stage::PublishMessage),
        "completion_unknown" if row.publications.iter().rev()
            .find(|record| record.role == row.operation_kind && record.phase == "completion_unknown")
            .is_some_and(|record| record.reason == "publication_timeout") =>
            (Code::RelayPublicationTimedOut, Stage::PublishMessage),
        "completion_unknown" => (Code::RelayPublicationUncertain, Stage::PublishMessage),
        "relay_accepted" => match row.push_phase.as_str() {
            "token_unavailable" => (Code::RecipientTokenUnavailable, Stage::PreparePush),
            "unobservable" if row.publications.iter().any(|record| {
                record.role == "push" && record.event_id.starts_with("gap:")
                    && record.phase == "unobservable" && record.reason == "push_unobservable"
            }) => (Code::NotificationServerDiscoveryFailed, Stage::DiscoverNotificationServer),
            "rejected" | "unobservable" | "terminal_failure" =>
                (Code::NotificationTriggerPublicationFailed, Stage::PublishPush),
            _ => return None,
        },
        _ => return None,
    };
    Some(Failure::new(code, stage, !row.settled(), Admission::Admitted))
}

pub fn publication_counters(row: &PreparedPublication) -> serde_json::Value {
    serde_json::json!({
        "messageAttempts": row.message_attempts,
        "messagePublicationAttempts": row.message_publication_attempts,
        "messageReconcileAttempts": row.message_reconcile_attempts,
        "unknownAttempts": row.unknown_attempts,
        "tokenWaitAttempts": row.token_wait_attempts,
        "pushPublicationAttempts": row.push_publication_attempts,
        "unobservableAttempts": row.unobservable_attempts,
        "pushAttempts": row.push_attempts,
        "operationAgeMs": clock::unix_ms().saturating_sub(row.started_at_ms),
        "startedAtMs": row.started_at_ms,
        "updatedAtMs": row.updated_at_ms,
    })
}

fn member_hex(member: &cgka_traits::group::Member) -> String {
    hex::encode(member.id.as_slice())
}

fn authorized_members(sender_hex: &str, binding: &AccountBinding) -> Vec<MemberId> {
    let mut ids = Vec::new();
    for hex_id in std::iter::once(sender_hex.to_owned())
        .chain(std::iter::once(binding.recipient_hex.clone()))
    {
        if let Ok(bytes) = hex::decode(hex_id) {
            if bytes.len() == 32 {
                ids.push(MemberId::new(bytes));
            }
        }
    }
    ids
}

#[allow(clippy::too_many_arguments)]
fn blank_publication(
    alert_id: &str,
    kind: &str,
    payload_sha256: [u8; 32],
    group_id: GroupId,
    message: TransportMessage,
    pending_ref: Option<u64>,
    needs_mdk_confirm: bool,
    welcomes: Vec<TransportMessage>,
    push_phase: &str,
) -> PreparedPublication {
    PreparedPublication {
        alert_id: alert_id.to_owned(),
        recipient_hex: String::new(),
        operation_kind: kind.to_owned(),
        payload_sha256,
        group_id,
        message,
        confirmed: false,
        message_phase: "accepted_pending".into(),
        pending_ref,
        needs_mdk_confirm,
        welcomes,
        push_trigger: None,
        push_published: false,
        push_phase: push_phase.to_owned(),
        push_event_id: None,
        started_at_ms: clock::unix_ms(),
        updated_at_ms: clock::unix_ms(),
        message_attempts: 1,
        message_publication_attempts: 0,
        message_reconcile_attempts: 0,
        unknown_attempts: 0,
        token_wait_attempts: 0,
        push_publication_attempts: 0,
        unobservable_attempts: 0,
        push_attempts: 0,
        publications: Vec::new(),
    }
}

fn map_storage(error: cgka_traits::StorageError) -> SessionError {
    SessionError::Storage(error.to_string())
}

fn map_engine(error: impl ToString) -> SessionError {
    SessionError::Engine(error.to_string())
}

fn persist(error: PersistError) -> SessionError {
    SessionError::Storage(error.to_string())
}

#[allow(dead_code)]
fn _epoch(epoch: EpochId) -> u64 {
    epoch.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn an_empty_account_generates_a_key_package_and_restores() {
        let session = Session::generate().unwrap();
        let package = session.fresh_key_package().await.unwrap();
        assert!(!package.bytes.is_empty());
        assert_eq!(package.protocol_profile, ProtocolProfile::Current);
        let key = [4u8; 32];
        let sealed = session.seal(&key, "watchdog").unwrap();
        let restored = Session::open(&key, "watchdog", &session.public_key_hex(), &sealed).unwrap();
        assert_eq!(restored.public_key_hex(), session.public_key_hex());
        let again = restored.fresh_key_package().await.unwrap();
        assert!(!again.bytes.is_empty());
    }

    #[tokio::test]
    async fn alert_admission_repins_after_folding_a_retained_peer_commit() {
        let sender = Session::generate().unwrap();
        let recipient = Session::generate().unwrap();
        let relay = "wss://relay.example".to_owned();
        sender.configure("watchdog", &recipient.public_key_hex(), std::slice::from_ref(&relay), false).unwrap();
        let mut package = recipient.fresh_key_package().await.unwrap();
        package.source = Some(cgka_traits::KeyPackageSource {
            event_id: cgka_traits::MessageId::new(vec![0x70; 32]),
        });
        let (group, mut welcomes) = sender.create_group("create-1", "watchdog", vec![package], vec![relay]).await.unwrap();
        recipient.join_welcome(welcomes.pop().unwrap()).await.unwrap();
        let before = sender.epoch(&group).unwrap();
        let (commit, _) = recipient.self_update("recipient-update", &group).await.unwrap();
        recipient.confirm("recipient-update").await.unwrap();
        sender.ingest(commit).await.unwrap();
        assert_eq!(sender.epoch(&group).unwrap(), before);

        let key = [5u8; 32];
        let identity = sender.public_key_hex();
        let sealed = sender.seal(&key, "watchdog").unwrap();
        let stale_copy = Session::open(&key, "watchdog", &identity, &sealed).unwrap();
        let sender = Session::open(&key, "watchdog", &identity, &sealed).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;

        // Reproduce the old single admission attempt against the same snapshot.
        let mut engine = stale_copy.engine().unwrap();
        let old_pin = engine.epoch_pin(&group).unwrap();
        let allowed = authorized_members(&identity, &stale_copy.binding().unwrap());
        let payload = MarmotAppEvent::new(
            identity, unix_now(), MARMOT_APP_EVENT_KIND_CHAT, Vec::new(), "watchdog alert",
        ).encode().unwrap();
        assert!(matches!(
            engine.send(SendIntent::AppMessage {
                group_id: group.clone(), payload, expected_epoch: Some(old_pin),
                only_to_members: Some(allowed),
            }).await,
            Err(cgka_traits::EngineError::AppMessageEpochMismatch { .. })
        ));

        let first = sender.send_chat("alert-1", &group, "watchdog alert").await.unwrap();
        assert_eq!(sender.epoch(&group).unwrap(), before + 1);
        assert_eq!(recipient.ingest(first.clone()).await.unwrap(), vec!["watchdog alert"]);
        let sealed = sender.seal(&key, "watchdog").unwrap();
        let reopened = Session::open(&key, "watchdog", &sender.public_key_hex(), &sealed).unwrap();
        assert_eq!(reopened.send_chat("alert-1", &group, "watchdog alert").await.unwrap(), first);
    }

    fn stored_chat(id: &str, event_id: &str) -> mdk_do_storage::PreparedPublication {
        use cgka_traits::{Timestamp, TransportEnvelope, TransportMessage, TransportSource};
        mdk_do_storage::PreparedPublication {
            alert_id: id.to_owned(),
            recipient_hex: String::new(),
            operation_kind: "chat".into(),
            payload_sha256: [7u8; 32],
            group_id: cgka_traits::GroupId::new(vec![1, 2, 3, 4]),
            message: TransportMessage {
                id: cgka_traits::MessageId::new(b"message-id".to_vec()),
                payload: format!(r#"{{"id":"{event_id}"}}"#).into_bytes(),
                timestamp: Timestamp(1),
                causal_deps: Vec::new(),
                source: TransportSource("nostr".into()),
                envelope: TransportEnvelope::GroupMessage {
                    transport_group_id: vec![1],
                },
            },
            confirmed: true,
            message_phase: "relay_accepted".into(),
            pending_ref: None,
            needs_mdk_confirm: false,
            welcomes: Vec::new(),
            push_trigger: None,
            push_published: false,
            push_phase: "not_attempted".into(),
            push_event_id: None,
            started_at_ms: 10,
            updated_at_ms: 10,
            message_attempts: 1,
            message_publication_attempts: 1,
            message_reconcile_attempts: 1,
            unknown_attempts: 0,
            token_wait_attempts: 0,
            push_publication_attempts: 0,
            unobservable_attempts: 0,
            push_attempts: 0,
            publications: Vec::new(),
        }
    }

    #[tokio::test]
    async fn a_later_success_is_not_erased_by_a_stale_acknowledgement() {
        let session = Session::generate().unwrap();
        session
            .storage()
            .put_publication(stored_chat("alert-1", "event-1"))
            .unwrap();
        session
            .note_message_outcome("alert-1", "relay_accepted", "event-1", "wss://later.example", "attempt-2", "")
            .await
            .unwrap();
        session
            .note_message_outcome(
                "alert-1",
                "completion_unknown",
                "event-1",
                "wss://earlier.example",
                "attempt-1",
                "publication_timeout",
            )
            .await
            .unwrap();
        let row = session.storage().publication("alert-1").unwrap().unwrap();
        assert_eq!(row.message_phase, "relay_accepted");
        assert!(session
            .note_message_outcome("alert-1", "relay_accepted", "other-event", "wss://x.example", "attempt-3", "")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn one_accepted_trigger_does_not_hide_an_unresolved_trigger() {
        let session = Session::generate().unwrap();
        let mut row = stored_chat("alert-1", "event-1");
        row.push_trigger = Some(
            serde_json::to_vec(&serde_json::json!([
                {"event": {"id": "trigger-a"}, "relays": ["wss://a.example"], "server": "s1", "fingerprints": ["sha256:aaa"], "phase": "prepared"},
                {"event": {"id": "trigger-b"}, "relays": ["wss://b.example"], "server": "s2", "fingerprints": ["sha256:bbb"], "phase": "prepared"}
            ]))
            .unwrap(),
        );
        session.storage().put_publication(row).unwrap();
        let before = session.storage().publication("alert-1").unwrap().unwrap().push_publication_attempts;
        session
            .stage_push("alert-1", br#"{"id":"ignored"}"#)
            .unwrap();
        let staged = session.storage().publication("alert-1").unwrap().unwrap();
        assert_eq!(staged.push_publication_attempts, before);
        session
            .note_trigger("alert-1", "relay_accepted", "trigger-a", "wss://a.example", "a1", "", "s1")
            .unwrap();
        let phase = session
            .note_trigger(
                "alert-1",
                "unobservable",
                "trigger-b",
                "wss://b.example",
                "b1",
                "publication_timeout",
                "s2",
            )
            .unwrap();
        assert_eq!(phase, "unobservable");
        let view = session.project_operation("alert-1").unwrap();
        assert_eq!(view["disposition"], "reconcile");
        assert_eq!(view["pushRetryable"], true);
        assert_eq!(view["error"], "publication_timeout");
        assert_eq!(view["messageAttempts"], 1);
        let triggers = view["triggers"].as_array().unwrap();
        assert_eq!(triggers.len(), 2);
        assert!(triggers.iter().any(|item| item["phase"] == "relay_accepted"));
        assert!(triggers.iter().any(|item| item["phase"] == "unobservable"));
        session
            .note_token_wait("alert-1")
            .unwrap();
        session
            .note_token_wait("alert-1")
            .unwrap();
        let waits = session.storage().publication("alert-1").unwrap().unwrap().token_wait_attempts;
        assert_eq!(waits, 2);
        let attempts = session
            .storage()
            .publication("alert-1")
            .unwrap()
            .unwrap()
            .push_publication_attempts;
        session.note_destination_gap("alert-1", "server-c").unwrap();
        let after_gap = session.storage().publication("alert-1").unwrap().unwrap();
        assert_eq!(after_gap.push_publication_attempts, attempts);
        let gap = session.project_operation("alert-1").unwrap();
        assert_eq!(gap["disposition"], "reconcile");
        assert!(gap["targets"].as_array().unwrap().iter().any(|item| item["eventId"] == "gap:server-c"));
    }

    #[tokio::test]
    async fn a_terminal_gap_is_visible_and_a_full_same_timestamp_page_is_not_skipped() {
        let session = Session::generate().unwrap();
        session.storage().put_publication(stored_chat("alert-1", "event-1")).unwrap();
        session
            .note_trigger("alert-1", "relay_accepted", "trigger-a", "wss://a.example", "a1", "", "s1")
            .unwrap();
        session.note_destination_gap("alert-1", "server-b").unwrap();
        let view = session.project_operation("alert-1").unwrap();
        assert_eq!(view["disposition"], "settled");
        assert_eq!(view["pushRetryable"], false);
        assert_eq!(view["error"], "push_unobservable");
        assert_eq!(view["evidence"], "partial_push");
        assert!(view["targets"].as_array().unwrap().iter().any(|item| {
            item["server"] == "server-b" && item["retryable"] == false
        }));
        session
            .note_trigger("alert-1", "unobservable", "trigger-a", "wss://a.example", "a2", "publication_timeout", "s1")
            .unwrap();
        let kept = session.project_operation("alert-1").unwrap();
        assert_eq!(kept["triggers"][0]["phase"], "relay_accepted");

        let page = vec![(20u64, "e1".into()), (20, "e2".into())];
        session.note_sync_page("group-445", &page, 2, true).unwrap();
        let cursor = session.storage().sync_cursors().unwrap();
        assert_eq!(cursor[0].until, Some(20));
        assert!(!cursor[0].caught_up);
        session.note_sync_page("group-445", &page, 2, true).unwrap();
        let again = session.storage().sync_cursors().unwrap();
        assert_eq!(again[0].until, Some(20));
        session
            .note_sync_page("group-445", &[(20, "e1".into()), (21, "e3".into())], 2, false)
            .unwrap();
        let failed = session.storage().sync_cursors().unwrap();
        assert!(!failed[0].caught_up);
        assert_eq!(failed[0].until, Some(20));
        session
            .note_sync_page("group-445", &[(30, "e4".into())], 2, true)
            .unwrap();
        let done = session.storage().sync_cursors().unwrap();
        assert!(done[0].caught_up);
        assert_eq!(done[0].since, 30);
        assert!(done[0].until.is_none());
    }

    #[tokio::test]
    async fn a_failed_key_package_publication_is_reused() {
        let session = Session::generate().unwrap();
        let first = session.ensure_key_package_event().await.unwrap();
        session
            .note_message_outcome(
                "key-package",
                "rejected",
                first["id"].as_str().unwrap(),
                "wss://relay.example",
                "attempt-1",
                "relay_rejected",
            )
            .await
            .unwrap();
        let second = session.ensure_key_package_event().await.unwrap();
        assert_eq!(first["id"], second["id"]);
    }
}
