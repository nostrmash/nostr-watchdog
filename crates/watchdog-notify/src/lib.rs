//! Notification transports.
//!
//! NIP-17 uses the same `nostr` revision MDK pins, via `GiftWrapBuilder`.
//! Telegram is an independent HTTPS call. Marmot message encryption and push
//! triggers stay in the official MDK; this crate records why that engine is
//! not linked into the Cloudflare build and validates only non-secret routing
//! metadata.
// `sign_inbox` returns `Err(())`: its only failure is an unusable signing key.
#![allow(clippy::result_unit_err)]

mod inbox;
mod nip17;
mod nip17_flow;

pub use inbox::{
    select_inbox, sign_inbox, validate_inbox_relays, verify_inbox_event, VerifiedInbox,
};
pub use nip17::{
    build_gift_wrap, event_json, generate_dedicated_sender, generate_operational_token,
    import_dedicated_sender, normalize_sender_secret, open_gift_wrap, parse_event, public_key_hex,
    recipient_pubkey, DedicatedSender, Nip17Error,
};
pub use nip17_flow::{
    auth_event_id, auth_frame, definitive_negative, discovery_relays, fold_discovery,
    interpret_cache, parse_relay_frame, partial_failure, publication_relays, verify_frames,
    AuthPolicy, AuthSession, CacheDecision, DiscoveryFold, InboxFrames, RelayControl, SessionStep,
    MAX_AUTH_CHALLENGES, MAX_DISCOVERY_RELAYS,
};

pub const MARMOT_ENGINE_STATUS: &str = "native_mdk_not_linked";

pub fn marmot_blocker() -> &'static str {
    "Native delivery uses the watchdog-marmot helper. The Worker does not link marmot-app. The only MDK StorageProvider at this revision is storage-sqlite on rusqlite 0.40 with bundled-sqlcipher-vendored-openssl. Push-trigger publication inside submit_text is best-effort and its relay result is not returned, so a published message stays push_disposition_unknown until reconciliation reaches an explicit terminal state."
}
