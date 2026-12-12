//! Platform-independent Watchdog domain logic.
//!
//! Check decisions, incident transitions, alert text, URL policy, and status
//! derivation live here. Cloudflare and the native binary both call this crate.
//! Nothing in this crate opens a socket or a database.
// The body parsers return `Err(())`: a caller only needs "not the expected shape".
#![allow(clippy::result_unit_err)]

pub mod ack_link;
pub mod catalog;
pub mod catalog_book;
pub mod classify;
pub mod clock;
pub mod crypto;
pub mod delivery;
pub mod domain;
pub mod email;
pub mod format;
pub mod group_auth;
pub mod heartbeat;
pub mod http_judge;
pub mod json_pointer;
pub mod locations;
pub mod marmot_conversation;
pub mod marmot_failure;
pub mod marmot_recovery;
pub mod net_judge;
pub mod operator;
pub mod protocol;
pub mod readiness;
pub mod redact;
pub mod security_feed;
pub mod semver;
pub mod settings;
pub mod status;
pub mod transition;
pub mod transport_health;
pub mod url_policy;
pub mod webhook;

pub use domain::*;
