use nostr::nips::nip59::{GiftWrapBuilder, UnwrappedGift};
use nostr::prelude::{
    Event, FinalizeEvent, Keys, Kind, PublicKey, SecretKey, Tag, Timestamp, ToBech32, UnsignedEvent,
};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum Nip17Error {
    #[error("sender key is invalid")]
    Sender,
    #[error("recipient is invalid")]
    Recipient,
    #[error("gift wrap could not be built")]
    Wrap,
    #[error("stored event is invalid")]
    Event,
}

pub fn recipient_pubkey(value: &str) -> Result<String, Nip17Error> {
    let key = PublicKey::parse(value.trim()).map_err(|_| Nip17Error::Recipient)?;
    key.xonly().map_err(|_| Nip17Error::Recipient)?;
    Ok(key.to_hex())
}

pub fn normalize_sender_secret(value: &str) -> Result<String, Nip17Error> {
    let key = SecretKey::parse(value.trim()).map_err(|_| Nip17Error::Sender)?;
    Ok(key.to_secret_hex())
}

/// A dedicated sender. `secret` is the nsec. Callers store it and do not log it.
pub struct DedicatedSender {
    pub secret: String,
    pub public_key: String,
    pub entropy: [u8; 32],
}

/// Generates a new Nostr identity for Watchdog. This is not a person's key.
pub fn generate_dedicated_sender() -> Result<DedicatedSender, &'static str> {
    dedicated(Keys::generate().secret_key())
}

/// Imports a dedicated sender the operator already holds. An npub is refused.
pub fn import_dedicated_sender(raw: &str) -> Result<DedicatedSender, &'static str> {
    let key = SecretKey::parse(raw.trim()).map_err(|_| "sender_key_invalid")?;
    dedicated(&key)
}

/// A random token for email, Telegram, or a probe. It is not a Nostr key.
pub fn generate_operational_token() -> Result<([u8; 32], String), &'static str> {
    let secret = Keys::generate().secret_key().to_secret_hex();
    let bytes = decode_hex32(&secret).map_err(|_| "sender_key_invalid")?;
    Ok((bytes, secret))
}

fn dedicated(key: &SecretKey) -> Result<DedicatedSender, &'static str> {
    let secret = key.to_bech32().map_err(|_| "sender_key_invalid")?;
    if !secret.starts_with("nsec1") {
        return Err("sender_key_invalid");
    }
    let entropy = decode_hex32(&key.to_secret_hex()).map_err(|_| "sender_key_invalid")?;
    let public_key = Keys::new(key.clone()).public_key().to_hex();
    Ok(DedicatedSender {
        secret,
        public_key,
        entropy,
    })
}

fn decode_hex32(value: &str) -> Result<[u8; 32], ()> {
    if value.len() != 64 {
        return Err(());
    }
    let mut out = [0u8; 32];
    for (index, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).map_err(|_| ())?;
    }
    Ok(out)
}

pub fn public_key_hex(nsec: &str) -> Result<String, Nip17Error> {
    let keys = Keys::parse(nsec.trim()).map_err(|_| Nip17Error::Sender)?;
    Ok(keys.public_key().to_hex())
}

pub fn build_gift_wrap(
    nsec: &str,
    recipient_hex: &str,
    message: &str,
    title: &str,
    created_at_secs: u64,
) -> Result<Event, Nip17Error> {
    let keys = Keys::parse(nsec.trim()).map_err(|_| Nip17Error::Sender)?;
    let receiver = PublicKey::from_hex(recipient_hex).map_err(|_| Nip17Error::Recipient)?;
    let rumor = UnsignedEvent::new(
        keys.public_key(),
        Timestamp::from_secs(created_at_secs),
        Kind::PrivateDirectMessage,
        [Tag::public_key(receiver), Tag::custom("subject", [title])],
        message,
    );
    GiftWrapBuilder::new(receiver, rumor)
        .finalize(&keys)
        .map_err(|_| Nip17Error::Wrap)
}

pub fn open_gift_wrap(
    event_json: &str,
    recipient_nsec: &str,
) -> Result<(String, String), Nip17Error> {
    let keys = Keys::parse(recipient_nsec.trim()).map_err(|_| Nip17Error::Recipient)?;
    let event = Event::from_json(event_json).map_err(|_| Nip17Error::Event)?;
    if event.kind != Kind::GiftWrap {
        return Err(Nip17Error::Event);
    }
    let opened = UnwrappedGift::from_gift_wrap(&keys, &event).map_err(|_| Nip17Error::Event)?;
    Ok((opened.rumor.content, opened.sender.to_hex()))
}

pub fn event_json(event: &Event) -> String {
    event.as_json()
}

pub fn parse_event(json: &str) -> Result<Event, Nip17Error> {
    Event::from_json(json).map_err(|_| Nip17Error::Event)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nostr::prelude::ToBech32;

    #[test]
    fn validates_and_normalizes_standard_key_formats() {
        let keys = Keys::generate();
        let secret = keys.secret_key();
        let pubkey = keys.public_key();
        assert_eq!(
            normalize_sender_secret(&secret.to_bech32().unwrap()).unwrap(),
            secret.to_secret_hex()
        );
        assert_eq!(
            normalize_sender_secret(&secret.to_secret_hex()).unwrap(),
            secret.to_secret_hex()
        );
        assert_eq!(
            recipient_pubkey(&pubkey.to_bech32().unwrap()).unwrap(),
            pubkey.to_hex()
        );
        assert_eq!(recipient_pubkey(&pubkey.to_hex()).unwrap(), pubkey.to_hex());
        assert!(normalize_sender_secret(&"0".repeat(64)).is_err());
        assert!(normalize_sender_secret("invalid").is_err());
        assert!(recipient_pubkey(&"f".repeat(64)).is_err());
        assert!(recipient_pubkey("invalid").is_err());
    }

    #[test]
    fn gift_wrap_round_trip_hides_plaintext_from_the_published_event() {
        let sender = Keys::generate();
        let recipient = Keys::generate();
        let event = build_gift_wrap(
            &sender.secret_key().to_bech32().unwrap(),
            &recipient.public_key().to_hex(),
            "disk is full",
            "SmartFlowSocial Watchdog",
            1_700_000_000,
        )
        .unwrap();
        let json = event.as_json();
        assert!(!json.contains("disk is full"));
        assert_eq!(event.kind, Kind::GiftWrap);
        let (content, author) =
            open_gift_wrap(&json, &recipient.secret_key().to_bech32().unwrap()).unwrap();
        assert!(
            open_gift_wrap(&json, &Keys::generate().secret_key().to_bech32().unwrap()).is_err()
        );
        assert_eq!(content, "disk is full");
        assert_eq!(author, sender.public_key().to_hex());
        let again = parse_event(&json).unwrap();
        assert_eq!(again.id, event.id);
    }
}
