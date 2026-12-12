//! One NIP-17 delivery path for the native process and the Worker.
//!
//! The relay adapter supplies sockets. This module decides which relays are
//! discovery relays and which relays may receive the gift wrap, persists the
//! signed event before the first publish, and reuses that event on retry.

use watchdog_core::catalog::{project_by_id, project_recipient_values, RecipientListError};
use watchdog_core::clock::Clock;
use watchdog_core::settings::load_settings;
use watchdog_core::url_policy::assert_wss_url;
pub use watchdog_notify::InboxFrames;
use watchdog_notify::{
    build_gift_wrap, definitive_negative, discovery_relays, event_json, fold_discovery,
    interpret_cache, parse_event, publication_relays, recipient_pubkey, verify_frames,
    CacheDecision,
};
use watchdog_store::{OperationalStore, OutboxRow};

use crate::delivery::DeliveryOutcome;

pub trait RelayIo {
    fn query_inbox(
        &self,
        relay: &str,
        author: &str,
        signer: Option<&str>,
        timeout_ms: i64,
    ) -> impl std::future::Future<Output = Result<InboxFrames, String>>;

    fn publish(
        &self,
        relay: &str,
        event_json: &str,
        signer: Option<&str>,
        timeout_ms: i64,
    ) -> impl std::future::Future<Output = Result<bool, String>>;
}

pub(crate) fn authorized_recipients(
    get: &impl Fn(&str) -> String,
    project_id: &str,
) -> Result<Vec<String>, &'static str> {
    let raw = project_recipient_values(&get("PROJECT_RECIPIENTS"), &get("ADMIN_NPUB"), project_id)
        .map_err(list_error)?;
    let mut recipients = Vec::with_capacity(raw.len());
    for value in raw {
        let hex = recipient_pubkey(&value).map_err(|_| "recipient_invalid")?;
        if !recipients.contains(&hex) {
            recipients.push(hex);
        }
    }
    if recipients.is_empty() {
        Err("recipient_missing")
    } else {
        Ok(recipients)
    }
}

pub(crate) fn nostr_dedupe_suffixes(recipients: &[String]) -> Vec<String> {
    // One recipient is bound the same way as many. An unsuffixed `nostr` key
    // is a legacy row and is not retargeted at whoever is configured now.
    recipients
        .iter()
        .map(|recipient| format!("nostr:{recipient}"))
        .collect()
}

pub(crate) fn append_nostr_alerts(
    get: &impl Fn(&str) -> String,
    project_id: &str,
    mut push: impl FnMut(&str),
) {
    match authorized_recipients(get, project_id) {
        Ok(recipients) => {
            for suffix in nostr_dedupe_suffixes(&recipients) {
                push(&suffix);
            }
        }
        // A missing or rejected list still queues one row. Delivery records
        // the configuration error instead of dropping the alert.
        Err(_) => push("nostr"),
    }
}

fn list_error(error: RecipientListError) -> &'static str {
    match error {
        RecipientListError::Missing => "recipient_missing",
        RecipientListError::Invalid => "recipient_invalid",
        RecipientListError::Limit => "recipient_limit",
    }
}

#[cfg(test)]
fn recipient_for_row<'a>(
    dedupe_key: &str,
    authorized: &'a [String],
) -> Result<&'a str, &'static str> {
    if authorized.is_empty() {
        return Err("recipient_missing");
    }
    if let Some(hex) = nip17_row_recipient(dedupe_key) {
        return authorized
            .iter()
            .find(|recipient| recipient.as_str() == hex)
            .map(String::as_str)
            .ok_or("recipient_unauthorized");
    }
    Err("recipient_unbound")
}

/// The recipient this row may be published to.
///
/// A suffixed key names the recipient. A stored gift wrap must seal that same
/// key. An older unsuffixed row is published only when its stored wrap names
/// someone who is still authorized. It is never guessed from the current list,
/// and it is never fanned out when the list grows.
fn bound_recipient(
    dedupe_key: &str,
    authorized: &[String],
    envelope: Option<&str>,
) -> Result<String, &'static str> {
    if let Some(hex) = nip17_row_recipient(dedupe_key) {
        if !authorized.iter().any(|recipient| recipient == hex) {
            return Err("recipient_unauthorized");
        }
        if let Some(json) = envelope {
            let sealed = sealed_recipient(json).ok_or("envelope_recipient_mismatch")?;
            if sealed != hex {
                return Err("envelope_recipient_mismatch");
            }
        }
        return Ok(hex.to_string());
    }
    let Some(json) = envelope else {
        return Err("recipient_unbound");
    };
    let sealed = sealed_recipient(json).ok_or("recipient_unbound")?;
    if authorized.iter().any(|recipient| recipient == &sealed) {
        Ok(sealed)
    } else {
        Err("recipient_unauthorized")
    }
}

fn sealed_recipient(json: &str) -> Option<String> {
    let event = parse_event(json).ok()?;
    if u16::from(event.kind) != 1059 {
        return None;
    }
    for tag in event.tags.iter() {
        let slice = tag.as_slice();
        if slice.first().map(String::as_str) != Some("p") {
            continue;
        }
        let hex = slice.get(1)?.to_ascii_lowercase();
        if hex.len() == 64 && hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return Some(hex);
        }
    }
    None
}

fn nip17_row_recipient(dedupe_key: &str) -> Option<&str> {
    let (head, tail) = dedupe_key.rsplit_once(':')?;
    if head.ends_with(":nostr")
        && tail.len() == 64
        && tail.chars().all(|ch| ch.is_ascii_hexdigit())
        && !tail.chars().any(|ch| ch.is_ascii_uppercase())
    {
        Some(tail)
    } else {
        None
    }
}

pub async fn deliver_nip17<S: OperationalStore, R: RelayIo, C: Clock>(
    store: &S,
    relay_io: &R,
    get: &impl Fn(&str) -> String,
    row: &OutboxRow,
    claim: &str,
    timeout_ms: i64,
    clock: &C,
) -> DeliveryOutcome {
    let settings = load_settings(get);
    if !store
        .extend_claim(
            &row.id,
            claim,
            clock.unix_ms() + settings.delivery_claim_ms,
            clock.unix_ms(),
        )
        .await
        .unwrap_or(false)
    {
        return retry("claim_lost");
    }
    let Some(project) = project_by_id(&row.project_id) else {
        return terminal("project_invalid");
    };
    let nsec = get(&project.sender_secret);
    if nsec.is_empty() {
        return terminal("sender_key_missing");
    }
    let authorized = match authorized_recipients(get, &project.id) {
        Ok(recipients) => recipients,
        Err(error) => return terminal(error),
    };
    let stored_envelope =
        row.envelope_json
            .clone()
            .or(store.read_envelope(&row.id).await.ok().flatten());
    let recipient = match bound_recipient(&row.dedupe_key, &authorized, stored_envelope.as_deref())
    {
        Ok(recipient) => recipient,
        Err(error) => return terminal(error),
    };
    let relays = match interpret_cache(
        store
            .relay_cache(&recipient, clock.unix_ms())
            .await
            .ok()
            .flatten(),
    ) {
        CacheDecision::Negative => return terminal("recipient_inbox_missing"),
        CacheDecision::Fresh(relays) => relays,
        CacheDecision::Discover => {
            let remembered = store.remembered_inbox(&recipient).await.unwrap_or_default();
            let candidates = discovery_relays(&settings.bootstrap, &remembered);
            if candidates.is_empty() {
                return terminal("bootstrap_relays_missing");
            }
            let mut verified = Vec::new();
            let mut completed = 0usize;
            let mut failures = 0usize;
            for relay in &candidates {
                if assert_wss_url(relay).is_err() {
                    failures += 1;
                    continue;
                }
                if !store
                    .extend_claim(
                        &row.id,
                        claim,
                        clock.unix_ms() + settings.delivery_claim_ms,
                        clock.unix_ms(),
                    )
                    .await
                    .unwrap_or(false)
                {
                    return retry("claim_lost");
                }
                match relay_io
                    .query_inbox(relay, &recipient, None, timeout_ms)
                    .await
                {
                    Ok(frames) => {
                        if frames.eose {
                            completed += 1;
                        } else {
                            failures += 1;
                        }
                        verified.extend(verify_frames(
                            &frames.events,
                            &recipient,
                            (clock.unix_ms() / 1000) as u64,
                        ));
                    }
                    Err(error) if error == "relay_auth_required" => {
                        failures += 1;
                    }
                    Err(_) => failures += 1,
                }
            }
            let fold = fold_discovery(&verified, completed, failures);
            if definitive_negative(&fold) {
                let _ = store
                    .save_relay_cache(
                        &recipient,
                        "[]",
                        true,
                        clock.unix_ms(),
                        clock.unix_ms() + settings.relay_ttl_seconds.min(300) * 1000,
                    )
                    .await;
                return terminal("recipient_inbox_missing");
            }
            if fold.relays.is_empty() {
                return retry("inbox_discovery_failed");
            }
            let relays = publication_relays(&fold.relays);
            let _ = store
                .save_relay_cache(
                    &recipient,
                    &serde_json::to_string(&relays).unwrap_or_else(|_| "[]".to_string()),
                    false,
                    clock.unix_ms(),
                    clock.unix_ms() + settings.relay_ttl_seconds * 1000,
                )
                .await;
            relays
        }
    };
    let relays = publication_relays(&relays);
    if relays.is_empty() {
        return terminal("recipient_inbox_missing");
    }
    if !store
        .extend_claim(
            &row.id,
            claim,
            clock.unix_ms() + settings.delivery_claim_ms,
            clock.unix_ms(),
        )
        .await
        .unwrap_or(false)
    {
        return retry("claim_lost");
    }
    let event_json = if let Some(stored) = stored_envelope {
        stored
    } else {
        let Ok(event) = build_gift_wrap(
            &nsec,
            &recipient,
            &row.payload_text,
            &project.contact_name,
            (row.created_at / 1000) as u64,
        ) else {
            return terminal("envelope_invalid");
        };
        let json = event_json(&event);
        match store
            .save_envelope(&row.id, claim, &json, clock.unix_ms())
            .await
        {
            Ok("saved") => json,
            Ok("exists") => store
                .read_envelope(&row.id)
                .await
                .ok()
                .flatten()
                .unwrap_or(json),
            _ => return terminal("envelope_invalid"),
        }
    };
    if sealed_recipient(&event_json).as_deref() != Some(recipient.as_str()) {
        return terminal("envelope_recipient_mismatch");
    }
    let Ok(event) = parse_event(&event_json) else {
        return terminal("envelope_invalid");
    };
    let event_id = event.id.to_hex();
    let mut accepted = Vec::new();
    let mut failed = Vec::new();
    for relay in &relays {
        if !store
            .extend_claim(
                &row.id,
                claim,
                clock.unix_ms() + settings.delivery_claim_ms,
                clock.unix_ms(),
            )
            .await
            .unwrap_or(false)
        {
            return retry("claim_lost");
        }
        match store.claim_ownership(&row.id, claim, clock.unix_ms()).await {
            Ok(watchdog_store::ClaimOwnership::Active { .. }) => {}
            _ => return retry("claim_lost"),
        }
        match relay_io
            .publish(relay, &event_json, Some(nsec.as_str()), timeout_ms)
            .await
        {
            Ok(true) => accepted.push(relay.clone()),
            _ => failed.push(relay.clone()),
        }
    }
    let published = !accepted.is_empty();
    DeliveryOutcome {
        accepted: published,
        terminal: false,
        hold_attempt: false,
        error: if !published {
            Some("relay_rejected".to_string())
        } else if failed.is_empty() {
            None
        } else {
            Some("partial_relay_acceptance".to_string())
        },
        accepted_relays: accepted,
        failed_relays: failed,
        message_phase: published.then(|| "message_accepted".to_string()),
        push_phase: None,
        message_event_id: Some(event_id),
        push_envelope: None,
        operation: None,
    }
}

fn terminal(error: &str) -> DeliveryOutcome {
    DeliveryOutcome {
        accepted: false,
        terminal: true,
        hold_attempt: false,
        error: Some(error.to_string()),
        accepted_relays: Vec::new(),
        failed_relays: Vec::new(),
        message_phase: None,
        push_phase: None,
        message_event_id: None,
        push_envelope: None,
        operation: None,
    }
}

fn retry(error: &str) -> DeliveryOutcome {
    DeliveryOutcome {
        accepted: false,
        terminal: false,
        hold_attempt: false,
        error: Some(error.to_string()),
        accepted_relays: Vec::new(),
        failed_relays: Vec::new(),
        message_phase: None,
        push_phase: None,
        message_event_id: None,
        push_envelope: None,
        operation: None,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use nostr::prelude::{Keys, ToBech32};
    use watchdog_core::clock::ManualClock;
    use watchdog_core::domain::{AlertClass, AlertDraft, Destination, Severity};
    use watchdog_notify::sign_inbox;
    use watchdog_store::{ClaimKind, OperationalStore, OutboxClaim, SqliteStore};

    use super::*;

    struct Scripted {
        inbox_on: String,
        inbox_json: String,
        published: Mutex<Vec<(String, String)>>,
    }

    impl RelayIo for Scripted {
        async fn query_inbox(
            &self,
            relay: &str,
            _author: &str,
            _signer: Option<&str>,
            _timeout_ms: i64,
        ) -> Result<InboxFrames, String> {
            if relay == self.inbox_on {
                Ok(InboxFrames {
                    events: vec![self.inbox_json.clone()],
                    eose: true,
                })
            } else {
                Ok(InboxFrames {
                    events: Vec::new(),
                    eose: true,
                })
            }
        }

        async fn publish(
            &self,
            relay: &str,
            event_json: &str,
            _signer: Option<&str>,
            _timeout_ms: i64,
        ) -> Result<bool, String> {
            self.published
                .lock()
                .unwrap()
                .push((relay.to_string(), event_json.to_string()));
            Ok(relay == "wss://inbox.example")
        }
    }

    fn draft(text: &str) -> AlertDraft {
        AlertDraft {
            id: "alt_nip17".to_string(),
            alert_class: AlertClass::Test,
            incident_id: None,
            monitor_id: "test-smartflowsocial".to_string(),
            project_id: "smartflowsocial".to_string(),
            dedupe_key: "test:nip17:1".to_string(),
            destination: Destination::Nostr,
            severity: Severity::Info,
            text: text.to_string(),
        }
    }

    #[tokio::test]
    async fn scripted_relay_publishes_only_to_the_advertised_inbox() {
        let store = SqliteStore::memory().unwrap();
        let recipient = Keys::generate();
        let sender = Keys::generate();
        let inbox = sign_inbox(
            &recipient.secret_key().to_bech32().unwrap(),
            &["wss://inbox.example/"],
            1_700_000_000,
        )
        .unwrap();
        let relay = Scripted {
            inbox_on: "wss://bootstrap.example".to_string(),
            inbox_json: inbox,
            published: Mutex::new(Vec::new()),
        };
        let mut alert = draft("disk is full");
        alert.dedupe_key = format!("test:nip17:1:nostr:{}", recipient.public_key().to_hex());
        store.insert_alert(&alert, 1_700_000_000_000).unwrap();
        let claimed = store
            .claim_outbox(&OutboxClaim {
                now: 1_700_000_000_000,
                claim_until: 1_700_000_120_000,
                destination: Some(Destination::Nostr),
                limit: 1,
                kind: ClaimKind::Delivery,
                oldest: 0,
                runtime_id: "test",
            })
            .unwrap();
        let claim = claimed[0].claim_token.clone().unwrap();
        let clock = ManualClock::new(1_700_000_000_000);
        let get = |key: &str| match key {
            "SFS_BOT_NSEC" => sender.secret_key().to_bech32().unwrap(),
            "ADMIN_NPUB" => recipient.public_key().to_hex(),
            "BOOTSTRAP_RELAYS" => "wss://bootstrap.example".to_string(),
            "DELIVERY_CLAIM_MS" => "120000".to_string(),
            _ => String::new(),
        };
        let first = deliver_nip17(&store, &relay, &get, &claimed[0], &claim, 5_000, &clock).await;
        assert!(first.accepted, "{first:?}");
        let published = relay.published.lock().unwrap().clone();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].0, "wss://inbox.example");
        assert!(!published[0].1.contains("disk is full"));
        let stored = store.read_envelope("alt_nip17").unwrap().unwrap();
        let again = store.claim_outbox(&OutboxClaim {
            now: clock.unix_ms(),
            claim_until: clock.unix_ms() + 120_000,
            destination: Some(Destination::Nostr),
            limit: 1,
            kind: ClaimKind::Delivery,
            oldest: 0,
            runtime_id: "test",
        });
        // The first delivery accepted the alert, so it is not claimed again.
        // A retry of the same stored envelope is what the outbox keeps.
        assert!(again.unwrap().is_empty());
        let event_id = first.message_event_id.clone().unwrap();
        assert!(stored.contains(&event_id));
        assert_eq!(
            parse_event(&stored).unwrap().id.to_hex(),
            parse_event(&published[0].1).unwrap().id.to_hex()
        );
    }

    #[tokio::test]
    async fn a_rejected_publish_is_retried_with_the_same_event_id() {
        let store = SqliteStore::memory().unwrap();
        let recipient = Keys::generate();
        let sender = Keys::generate();
        let inbox = sign_inbox(
            &recipient.secret_key().to_bech32().unwrap(),
            &["wss://inbox.example/"],
            1_700_000_000,
        )
        .unwrap();
        let relay = Scripted {
            inbox_on: "wss://bootstrap.example".to_string(),
            inbox_json: inbox,
            published: Mutex::new(Vec::new()),
        };
        let mut alert = draft("disk is full");
        alert.dedupe_key = format!("test:nip17:1:nostr:{}", recipient.public_key().to_hex());
        store.insert_alert(&alert, 1_700_000_000_000).unwrap();
        let claimed = store
            .claim_outbox(&OutboxClaim {
                now: 1_700_000_000_000,
                claim_until: 1_700_000_120_000,
                destination: Some(Destination::Nostr),
                limit: 1,
                kind: ClaimKind::Delivery,
                oldest: 0,
                runtime_id: "test",
            })
            .unwrap();
        let claim = claimed[0].claim_token.clone().unwrap();
        let clock = ManualClock::new(1_700_000_000_000);
        let get = |key: &str| match key {
            "SFS_BOT_NSEC" => sender.secret_key().to_bech32().unwrap(),
            "ADMIN_NPUB" => recipient.public_key().to_hex(),
            "BOOTSTRAP_RELAYS" => "wss://bootstrap.example".to_string(),
            "DELIVERY_CLAIM_MS" => "120000".to_string(),
            _ => String::new(),
        };
        // The scripted adapter accepts only the inbox relay. Point publication
        // at a relay that rejects once by using a fresh adapter whose publish
        // fails, then a second adapter that accepts the stored event.
        let rejecting = RejectOnce {
            inner: &relay,
            failed: Mutex::new(false),
        };
        let first =
            deliver_nip17(&store, &rejecting, &get, &claimed[0], &claim, 5_000, &clock).await;
        assert!(!first.accepted, "{first:?}");
        let stored = store.read_envelope("alt_nip17").unwrap().unwrap();
        let first_id = parse_event(&stored).unwrap().id.to_hex();
        let mut row = claimed[0].clone();
        row.envelope_json = Some(stored.clone());
        let second = deliver_nip17(&store, &relay, &get, &row, &claim, 5_000, &clock).await;
        assert!(second.accepted, "{second:?}");
        assert_eq!(second.message_event_id.as_deref(), Some(first_id.as_str()));
        let published = relay.published.lock().unwrap().clone();
        assert!(published
            .iter()
            .all(|(target, _)| target == "wss://inbox.example"));
        assert!(published.len() >= 2);
        let ids: Vec<_> = published
            .iter()
            .map(|(_, json)| parse_event(json).unwrap().id.to_hex())
            .collect();
        assert!(ids.iter().all(|id| id == &first_id));
    }

    struct RejectOnce<'a> {
        inner: &'a Scripted,
        failed: Mutex<bool>,
    }

    impl RelayIo for RejectOnce<'_> {
        async fn query_inbox(
            &self,
            relay: &str,
            author: &str,
            signer: Option<&str>,
            timeout_ms: i64,
        ) -> Result<InboxFrames, String> {
            self.inner
                .query_inbox(relay, author, signer, timeout_ms)
                .await
        }

        async fn publish(
            &self,
            relay: &str,
            event_json: &str,
            signer: Option<&str>,
            timeout_ms: i64,
        ) -> Result<bool, String> {
            let rejects_now = !std::mem::replace(&mut *self.failed.lock().unwrap(), true);
            if rejects_now {
                self.inner
                    .published
                    .lock()
                    .unwrap()
                    .push((relay.to_string(), event_json.to_string()));
                return Ok(false);
            }
            self.inner
                .publish(relay, event_json, signer, timeout_ms)
                .await
        }
    }

    #[test]
    fn a_recipient_list_keeps_one_copy_of_a_key_and_rejects_nine() {
        let first = Keys::generate();
        let second = Keys::generate();
        let map = serde_json::json!({
            "smartflowsocial": [
                first.public_key().to_bech32().unwrap(),
                first.public_key().to_hex(),
                second.public_key().to_hex(),
            ]
        })
        .to_string();
        let get = |key: &str| match key {
            "PROJECT_RECIPIENTS" => map.clone(),
            _ => String::new(),
        };
        let recipients = authorized_recipients(&get, "smartflowsocial").unwrap();
        assert_eq!(
            recipients,
            vec![first.public_key().to_hex(), second.public_key().to_hex()]
        );
        assert_eq!(
            nostr_dedupe_suffixes(&recipients),
            vec![
                format!("nostr:{}", first.public_key().to_hex()),
                format!("nostr:{}", second.public_key().to_hex()),
            ]
        );
        let nine: Vec<_> = (0..9)
            .map(|_| Keys::generate().public_key().to_hex())
            .collect();
        let too_many = serde_json::json!({"smartflowsocial": nine}).to_string();
        let get = |key: &str| match key {
            "PROJECT_RECIPIENTS" => too_many.clone(),
            _ => String::new(),
        };
        assert_eq!(
            authorized_recipients(&get, "smartflowsocial"),
            Err("recipient_limit")
        );
        assert_eq!(
            recipient_for_row(
                &format!("incident:inc_1:open:nostr:{}", first.public_key().to_hex()),
                &[second.public_key().to_hex()]
            ),
            Err("recipient_unauthorized")
        );
        assert_eq!(
            nostr_dedupe_suffixes(&[first.public_key().to_hex()]),
            vec![format!("nostr:{}", first.public_key().to_hex())]
        );
        assert_eq!(
            recipient_for_row("incident:inc_1:open:nostr", &recipients),
            Err("recipient_unbound")
        );
        assert_eq!(
            recipient_for_row("incident:inc_1:open:nostr", &[first.public_key().to_hex()]),
            Err("recipient_unbound")
        );
        let mut suffixes = Vec::new();
        append_nostr_alerts(&|_| String::new(), "smartflowsocial", |tail| {
            suffixes.push(tail.to_string());
        });
        assert_eq!(suffixes, ["nostr"]);
    }

    #[tokio::test]
    async fn each_listed_recipient_gets_its_own_gift_wrap() {
        let store = SqliteStore::memory().unwrap();
        let first = Keys::generate();
        let second = Keys::generate();
        let sender = Keys::generate();
        let first_inbox = sign_inbox(
            &first.secret_key().to_bech32().unwrap(),
            &["wss://first.example/"],
            1_700_000_000,
        )
        .unwrap();
        let second_inbox = sign_inbox(
            &second.secret_key().to_bech32().unwrap(),
            &["wss://second.example/"],
            1_700_000_000,
        )
        .unwrap();
        let published = Mutex::new(Vec::new());
        let relay = SplitInbox {
            first: first.public_key().to_hex(),
            second: second.public_key().to_hex(),
            first_inbox,
            second_inbox,
            published: &published,
        };
        let map = serde_json::json!({
            "smartflowsocial": [first.public_key().to_hex(), second.public_key().to_hex()]
        })
        .to_string();
        let mut drafts = Vec::new();
        for recipient in [first.public_key().to_hex(), second.public_key().to_hex()] {
            let mut row = draft("disk is full");
            row.id = format!("alt_{recipient}");
            row.dedupe_key = format!("incident:inc_1:open:nostr:{recipient}");
            drafts.push(row);
        }
        for row in &drafts {
            store.insert_alert(row, 1_700_000_000_000).unwrap();
        }
        let claimed = store
            .claim_outbox(&OutboxClaim {
                now: 1_700_000_000_000,
                claim_until: 1_700_000_120_000,
                destination: Some(Destination::Nostr),
                limit: 2,
                kind: ClaimKind::Delivery,
                oldest: 0,
                runtime_id: "test",
            })
            .unwrap();
        assert_eq!(claimed.len(), 2);
        let clock = ManualClock::new(1_700_000_000_000);
        let get = |key: &str| match key {
            "SFS_BOT_NSEC" => sender.secret_key().to_bech32().unwrap(),
            "PROJECT_RECIPIENTS" => map.clone(),
            "BOOTSTRAP_RELAYS" => "wss://bootstrap.example".to_string(),
            "DELIVERY_CLAIM_MS" => "120000".to_string(),
            _ => String::new(),
        };
        let mut event_ids = Vec::new();
        for row in &claimed {
            let claim = row.claim_token.clone().unwrap();
            let outcome = deliver_nip17(&store, &relay, &get, row, &claim, 5_000, &clock).await;
            assert!(outcome.accepted, "{outcome:?}");
            event_ids.push(outcome.message_event_id.unwrap());
        }
        assert_ne!(event_ids[0], event_ids[1]);
        let sent = published.lock().unwrap().clone();
        let targets: std::collections::BTreeSet<_> =
            sent.iter().map(|(relay, _)| relay.clone()).collect();
        assert_eq!(
            targets,
            ["wss://first.example", "wss://second.example"]
                .into_iter()
                .map(str::to_string)
                .collect()
        );
    }

    fn config_for(sender: &Keys, recipient_hex: &str) -> impl Fn(&str) -> String {
        let nsec = sender.secret_key().to_bech32().unwrap();
        let recipient_hex = recipient_hex.to_string();
        move |key: &str| match key {
            "SFS_BOT_NSEC" => nsec.clone(),
            "ADMIN_NPUB" => recipient_hex.clone(),
            "BOOTSTRAP_RELAYS" => "wss://bootstrap.example".to_string(),
            "DELIVERY_CLAIM_MS" => "120000".to_string(),
            _ => String::new(),
        }
    }

    fn scripted_for(recipient: &Keys) -> Scripted {
        Scripted {
            inbox_on: "wss://bootstrap.example".to_string(),
            inbox_json: sign_inbox(
                &recipient.secret_key().to_bech32().unwrap(),
                &["wss://inbox.example/"],
                1_700_000_000,
            )
            .unwrap(),
            published: Mutex::new(Vec::new()),
        }
    }

    fn claim_bound(
        store: &SqliteStore,
        recipient_hex: &str,
    ) -> (watchdog_store::OutboxRow, String) {
        let mut alert = draft("disk is full");
        alert.dedupe_key = format!("incident:inc_1:open:nostr:{recipient_hex}");
        store.insert_alert(&alert, 1_700_000_000_000).unwrap();
        let claimed = store
            .claim_outbox(&OutboxClaim {
                now: 1_700_000_000_000,
                claim_until: 1_700_000_120_000,
                destination: Some(Destination::Nostr),
                limit: 1,
                kind: ClaimKind::Delivery,
                oldest: 0,
                runtime_id: "test",
            })
            .unwrap();
        let claim = claimed[0].claim_token.clone().unwrap();
        (claimed[0].clone(), claim)
    }

    #[tokio::test]
    async fn single_recipient_change_before_first_dispatch() {
        let store = SqliteStore::memory().unwrap();
        let original = Keys::generate();
        let replacement = Keys::generate();
        let sender = Keys::generate();
        let relay = scripted_for(&original);
        let (row, claim) = claim_bound(&store, &original.public_key().to_hex());
        let clock = ManualClock::new(1_700_000_000_000);
        let get = config_for(&sender, &replacement.public_key().to_hex());
        let outcome = deliver_nip17(&store, &relay, &get, &row, &claim, 5_000, &clock).await;
        assert!(outcome.terminal, "{outcome:?}");
        assert_eq!(outcome.error.as_deref(), Some("recipient_unauthorized"));
        assert!(relay.published.lock().unwrap().is_empty());
        assert!(store.read_envelope(&row.id).unwrap().is_none());
    }

    #[tokio::test]
    async fn recipient_change_after_envelope_persistence() {
        let store = SqliteStore::memory().unwrap();
        let original = Keys::generate();
        let replacement = Keys::generate();
        let sender = Keys::generate();
        let relay = scripted_for(&original);
        let (row, claim) = claim_bound(&store, &original.public_key().to_hex());
        let clock = ManualClock::new(1_700_000_000_000);
        let get = config_for(&sender, &original.public_key().to_hex());
        let rejecting = RejectOnce {
            inner: &relay,
            failed: Mutex::new(false),
        };
        let first = deliver_nip17(&store, &rejecting, &get, &row, &claim, 5_000, &clock).await;
        assert!(!first.accepted, "{first:?}");
        let stored = store.read_envelope(&row.id).unwrap().unwrap();
        let mut retry = row.clone();
        retry.envelope_json = Some(stored.clone());
        let changed = config_for(&sender, &replacement.public_key().to_hex());
        let second = deliver_nip17(&store, &relay, &changed, &retry, &claim, 5_000, &clock).await;
        assert!(second.terminal, "{second:?}");
        assert_eq!(second.error.as_deref(), Some("recipient_unauthorized"));
        assert_eq!(relay.published.lock().unwrap().len(), 1);
        assert_eq!(
            store.read_envelope(&row.id).unwrap().as_deref(),
            Some(stored.as_str())
        );
        assert_eq!(
            super::sealed_recipient(&stored).as_deref(),
            Some(original.public_key().to_hex().as_str())
        );
    }

    #[tokio::test]
    async fn recipient_removal_during_retry() {
        let store = SqliteStore::memory().unwrap();
        let original = Keys::generate();
        let sender = Keys::generate();
        let relay = scripted_for(&original);
        let (row, claim) = claim_bound(&store, &original.public_key().to_hex());
        let clock = ManualClock::new(1_700_000_000_000);
        let get = config_for(&sender, &original.public_key().to_hex());
        let rejecting = RejectOnce {
            inner: &relay,
            failed: Mutex::new(false),
        };
        let first = deliver_nip17(&store, &rejecting, &get, &row, &claim, 5_000, &clock).await;
        assert!(!first.accepted, "{first:?}");
        let stored = store.read_envelope(&row.id).unwrap().unwrap();
        let mut retry = row.clone();
        retry.envelope_json = Some(stored);
        let removed = |key: &str| match key {
            "SFS_BOT_NSEC" => sender.secret_key().to_bech32().unwrap(),
            "BOOTSTRAP_RELAYS" => "wss://bootstrap.example".to_string(),
            "DELIVERY_CLAIM_MS" => "120000".to_string(),
            _ => String::new(),
        };
        let second = deliver_nip17(&store, &relay, &removed, &retry, &claim, 5_000, &clock).await;
        assert!(second.terminal, "{second:?}");
        assert_eq!(second.error.as_deref(), Some("recipient_missing"));
        assert_eq!(relay.published.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn multi_recipient_independent_failures() {
        let store = SqliteStore::memory().unwrap();
        let first = Keys::generate();
        let second = Keys::generate();
        let sender = Keys::generate();
        let first_hex = first.public_key().to_hex();
        let second_hex = second.public_key().to_hex();
        let published = Mutex::new(Vec::new());
        let relay = Independent {
            first: first_hex.clone(),
            second: second_hex.clone(),
            first_inbox: sign_inbox(
                &first.secret_key().to_bech32().unwrap(),
                &["wss://first.example/"],
                1_700_000_000,
            )
            .unwrap(),
            second_inbox: sign_inbox(
                &second.secret_key().to_bech32().unwrap(),
                &["wss://second.example/"],
                1_700_000_000,
            )
            .unwrap(),
            published: &published,
        };
        for recipient in [&first_hex, &second_hex] {
            let mut row = draft("disk is full");
            row.id = format!("alt_{recipient}");
            row.dedupe_key = format!("incident:inc_1:open:nostr:{recipient}");
            store.insert_alert(&row, 1_700_000_000_000).unwrap();
        }
        let claimed = store
            .claim_outbox(&OutboxClaim {
                now: 1_700_000_000_000,
                claim_until: 1_700_000_120_000,
                destination: Some(Destination::Nostr),
                limit: 2,
                kind: ClaimKind::Delivery,
                oldest: 0,
                runtime_id: "test",
            })
            .unwrap();
        let map = serde_json::json!({"smartflowsocial": [first_hex, second_hex]}).to_string();
        let nsec = sender.secret_key().to_bech32().unwrap();
        let clock = ManualClock::new(1_700_000_000_000);
        let get = |key: &str| match key {
            "SFS_BOT_NSEC" => nsec.clone(),
            "PROJECT_RECIPIENTS" => map.clone(),
            "BOOTSTRAP_RELAYS" => "wss://bootstrap.example".to_string(),
            "DELIVERY_CLAIM_MS" => "120000".to_string(),
            _ => String::new(),
        };
        let mut accepted = 0;
        let mut rejected = 0;
        for row in &claimed {
            let claim = row.claim_token.clone().unwrap();
            let outcome = deliver_nip17(&store, &relay, &get, row, &claim, 5_000, &clock).await;
            if outcome.accepted {
                accepted += 1;
            } else {
                rejected += 1;
                assert_eq!(outcome.error.as_deref(), Some("relay_rejected"));
            }
        }
        assert_eq!((accepted, rejected), (1, 1));
        let sent = published.lock().unwrap().clone();
        assert!(sent.iter().any(|(relay, _)| relay == "wss://first.example"));
        assert!(sent
            .iter()
            .any(|(relay, _)| relay == "wss://second.example"));
        let ids: std::collections::BTreeSet<_> = sent
            .iter()
            .map(|(_, json)| parse_event(json).unwrap().id.to_hex())
            .collect();
        assert_eq!(ids.len(), 2);
    }

    #[tokio::test]
    async fn one_to_many_transition_does_not_fan_out_a_historical_row() {
        let store = SqliteStore::memory().unwrap();
        let original = Keys::generate();
        let added = Keys::generate();
        let sender = Keys::generate();
        let relay = scripted_for(&original);
        let mut alert = draft("disk is full");
        alert.dedupe_key = "incident:inc_1:open:nostr".to_string();
        store.insert_alert(&alert, 1_700_000_000_000).unwrap();
        let claimed = store
            .claim_outbox(&OutboxClaim {
                now: 1_700_000_000_000,
                claim_until: 1_700_000_120_000,
                destination: Some(Destination::Nostr),
                limit: 1,
                kind: ClaimKind::Delivery,
                oldest: 0,
                runtime_id: "test",
            })
            .unwrap();
        let claim = claimed[0].claim_token.clone().unwrap();
        let clock = ManualClock::new(1_700_000_000_000);
        let nsec = sender.secret_key().to_bech32().unwrap();
        let many = serde_json::json!({
            "smartflowsocial": [original.public_key().to_hex(), added.public_key().to_hex()]
        })
        .to_string();
        let get = |key: &str| match key {
            "SFS_BOT_NSEC" => nsec.clone(),
            "PROJECT_RECIPIENTS" => many.clone(),
            "BOOTSTRAP_RELAYS" => "wss://bootstrap.example".to_string(),
            "DELIVERY_CLAIM_MS" => "120000".to_string(),
            _ => String::new(),
        };
        let unbound = deliver_nip17(&store, &relay, &get, &claimed[0], &claim, 5_000, &clock).await;
        assert_eq!(unbound.error.as_deref(), Some("recipient_unbound"));
        assert!(relay.published.lock().unwrap().is_empty());
        let event = super::build_gift_wrap(
            &nsec,
            &original.public_key().to_hex(),
            "disk is full",
            "SmartFlowSocial Watchdog",
            1_700_000_000,
        )
        .unwrap();
        let json = super::event_json(&event);
        assert_eq!(
            store
                .save_envelope(&claimed[0].id, &claim, &json, clock.unix_ms())
                .unwrap(),
            "saved"
        );
        let mut historical = claimed[0].clone();
        historical.envelope_json = Some(json.clone());
        let published =
            deliver_nip17(&store, &relay, &get, &historical, &claim, 5_000, &clock).await;
        assert!(published.accepted, "{published:?}");
        let sent = relay.published.lock().unwrap().clone();
        assert_eq!(sent.len(), 1);
        assert_eq!(
            super::sealed_recipient(&sent[0].1).as_deref(),
            Some(original.public_key().to_hex().as_str())
        );
        assert_eq!(
            store.read_envelope(&claimed[0].id).unwrap().as_deref(),
            Some(json.as_str())
        );
    }

    #[tokio::test]
    async fn sender_rotation_keeps_the_operation_identity() {
        let store = SqliteStore::memory().unwrap();
        let recipient = Keys::generate();
        let first_sender = Keys::generate();
        let rotated = Keys::generate();
        let relay = scripted_for(&recipient);
        let (row, claim) = claim_bound(&store, &recipient.public_key().to_hex());
        let clock = ManualClock::new(1_700_000_000_000);
        let nsec = Mutex::new(first_sender.secret_key().to_bech32().unwrap());
        let recipient_hex = recipient.public_key().to_hex();
        let get = |key: &str| match key {
            "SFS_BOT_NSEC" => nsec.lock().unwrap().clone(),
            "ADMIN_NPUB" => recipient_hex.clone(),
            "BOOTSTRAP_RELAYS" => "wss://bootstrap.example".to_string(),
            "DELIVERY_CLAIM_MS" => "120000".to_string(),
            _ => String::new(),
        };
        let rejecting = RejectOnce {
            inner: &relay,
            failed: Mutex::new(false),
        };
        let first = deliver_nip17(&store, &rejecting, &get, &row, &claim, 5_000, &clock).await;
        assert!(!first.accepted, "{first:?}");
        let stored = store.read_envelope(&row.id).unwrap().unwrap();
        let first_id = parse_event(&stored).unwrap().id.to_hex();
        *nsec.lock().unwrap() = rotated.secret_key().to_bech32().unwrap();
        let mut retry = row.clone();
        retry.envelope_json = Some(stored);
        let second = deliver_nip17(&store, &relay, &get, &retry, &claim, 5_000, &clock).await;
        assert!(second.accepted, "{second:?}");
        assert_eq!(second.message_event_id.as_deref(), Some(first_id.as_str()));
        let again = draft("disk is full");
        let mut rotated_row = again;
        rotated_row.id = "alt_rotated".to_string();
        rotated_row.dedupe_key = format!("incident:inc_1:open:nostr:{recipient_hex}");
        store.insert_alert(&rotated_row, clock.unix_ms()).unwrap();
        assert!(
            store.read_alert("alt_rotated").await.unwrap().is_none(),
            "sender rotation must not create a second operation for the same recipient"
        );
    }

    #[tokio::test]
    async fn restart_retry_reuses_the_bound_envelope() {
        let store = SqliteStore::memory().unwrap();
        let recipient = Keys::generate();
        let sender = Keys::generate();
        let relay = scripted_for(&recipient);
        let (row, claim) = claim_bound(&store, &recipient.public_key().to_hex());
        let clock = ManualClock::new(1_700_000_000_000);
        let get = config_for(&sender, &recipient.public_key().to_hex());
        let rejecting = RejectOnce {
            inner: &relay,
            failed: Mutex::new(false),
        };
        let first = deliver_nip17(&store, &rejecting, &get, &row, &claim, 5_000, &clock).await;
        assert!(!first.accepted, "{first:?}");
        let stored = store.read_envelope(&row.id).unwrap().unwrap();
        let mut retry = row;
        retry.envelope_json = Some(stored.clone());
        let second = deliver_nip17(&store, &relay, &get, &retry, &claim, 5_000, &clock).await;
        assert!(second.accepted, "{second:?}");
        assert_eq!(
            second.message_event_id.as_deref(),
            Some(parse_event(&stored).unwrap().id.to_hex().as_str())
        );
    }

    #[tokio::test]
    async fn historical_recipient_is_preserved_when_the_list_changes() {
        let store = SqliteStore::memory().unwrap();
        let original = Keys::generate();
        let sender = Keys::generate();
        let relay = scripted_for(&original);
        let (row, claim) = claim_bound(&store, &original.public_key().to_hex());
        let clock = ManualClock::new(1_700_000_000_000);
        let get = config_for(&sender, &original.public_key().to_hex());
        let rejecting = RejectOnce {
            inner: &relay,
            failed: Mutex::new(false),
        };
        assert!(
            !deliver_nip17(&store, &rejecting, &get, &row, &claim, 5_000, &clock)
                .await
                .accepted
        );
        let stored = store.read_envelope(&row.id).unwrap().unwrap();
        let key = row.dedupe_key.clone();
        let mut retry = row;
        retry.envelope_json = Some(stored.clone());
        let replacement = Keys::generate();
        let changed = config_for(&sender, &replacement.public_key().to_hex());
        let outcome = deliver_nip17(&store, &relay, &changed, &retry, &claim, 5_000, &clock).await;
        assert_eq!(outcome.error.as_deref(), Some("recipient_unauthorized"));
        assert_eq!(retry.dedupe_key, key);
        assert_eq!(
            store.read_envelope(&retry.id).unwrap().as_deref(),
            Some(stored.as_str())
        );
    }

    struct Independent<'a> {
        first: String,
        second: String,
        first_inbox: String,
        second_inbox: String,
        published: &'a Mutex<Vec<(String, String)>>,
    }

    impl RelayIo for Independent<'_> {
        async fn query_inbox(
            &self,
            relay: &str,
            author: &str,
            _signer: Option<&str>,
            _timeout_ms: i64,
        ) -> Result<InboxFrames, String> {
            if relay != "wss://bootstrap.example" {
                return Ok(InboxFrames {
                    events: Vec::new(),
                    eose: true,
                });
            }
            let event = if author == self.first {
                self.first_inbox.clone()
            } else if author == self.second {
                self.second_inbox.clone()
            } else {
                String::new()
            };
            Ok(InboxFrames {
                events: if event.is_empty() {
                    Vec::new()
                } else {
                    vec![event]
                },
                eose: true,
            })
        }

        async fn publish(
            &self,
            relay: &str,
            event_json: &str,
            _signer: Option<&str>,
            _timeout_ms: i64,
        ) -> Result<bool, String> {
            self.published
                .lock()
                .unwrap()
                .push((relay.to_string(), event_json.to_string()));
            Ok(relay == "wss://first.example")
        }
    }

    struct SplitInbox<'a> {
        first: String,
        second: String,
        first_inbox: String,
        second_inbox: String,
        published: &'a Mutex<Vec<(String, String)>>,
    }

    impl RelayIo for SplitInbox<'_> {
        async fn query_inbox(
            &self,
            relay: &str,
            author: &str,
            _signer: Option<&str>,
            _timeout_ms: i64,
        ) -> Result<InboxFrames, String> {
            if relay != "wss://bootstrap.example" {
                return Ok(InboxFrames {
                    events: Vec::new(),
                    eose: true,
                });
            }
            let event = if author == self.first {
                self.first_inbox.clone()
            } else if author == self.second {
                self.second_inbox.clone()
            } else {
                String::new()
            };
            Ok(InboxFrames {
                events: if event.is_empty() {
                    Vec::new()
                } else {
                    vec![event]
                },
                eose: true,
            })
        }

        async fn publish(
            &self,
            relay: &str,
            event_json: &str,
            _signer: Option<&str>,
            _timeout_ms: i64,
        ) -> Result<bool, String> {
            self.published
                .lock()
                .unwrap()
                .push((relay.to_string(), event_json.to_string()));
            Ok(relay == "wss://first.example" || relay == "wss://second.example")
        }
    }
}
