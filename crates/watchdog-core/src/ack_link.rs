//! A link that can acknowledge one open incident and nothing else.
//!
//! The token is an HMAC over the action, the incident id, and an expiry.
//! It is not an operator credential. GET renders a confirmation page.
//! Only the page's POST acknowledges the incident.

use base64::Engine as _;

use crate::crypto::{hmac_sha256_hex, verify_hmac_sha256};
use crate::domain::NoticeEvent;

/// How long a newly issued link remains usable.
pub const TTL_MS: i64 = 6 * 60 * 60 * 1000;

const ACTION: &str = "acknowledge";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AckGrant {
    pub incident_id: String,
    pub expires_at: i64,
}

/// The https origin a link is attached to, with no query, fragment, user, or trailing slash.
pub fn ack_base(value: &str) -> Option<String> {
    if value.is_empty() {
        return None;
    }
    let url = url::Url::parse(value).ok()?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    Some(url.as_str().trim_end_matches('/').to_string())
}

/// Issue a token. The secret must be at least 16 characters. The incident id
/// is the id already stored for that incident.
pub fn issue(secret: &str, incident_id: &str, now: i64) -> Option<String> {
    if !usable_secret(secret) || !incident_id_ok(incident_id) {
        return None;
    }
    let expires_at = now.saturating_add(TTL_MS);
    let message = format!("{ACTION}\n{incident_id}\n{expires_at}");
    let mac = hmac_sha256_hex(secret, &message);
    let body = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(message.as_bytes());
    Some(format!("{body}.{mac}"))
}

pub fn open(secret: &str, token: &str, now: i64) -> Option<AckGrant> {
    if !usable_secret(secret) || token.len() > 512 || token.chars().any(|ch| ch.is_control()) {
        return None;
    }
    let (body, mac) = token.split_once('.')?;
    if body.is_empty() || mac.len() != 64 {
        return None;
    }
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(body)
        .ok()?;
    let message = std::str::from_utf8(&bytes).ok()?;
    if !verify_hmac_sha256(secret, message, mac) {
        return None;
    }
    let mut parts = message.split('\n');
    let action = parts.next()?;
    let incident_id = parts.next()?;
    let expires_at = parts.next()?.parse::<i64>().ok()?;
    if parts.next().is_some() || action != ACTION || !incident_id_ok(incident_id) {
        return None;
    }
    if now > expires_at {
        return None;
    }
    Some(AckGrant {
        incident_id: incident_id.to_string(),
        expires_at,
    })
}

/// The absolute link, or nothing when the feature is off or the incident is closing.
pub fn link_for(
    base: Option<&str>,
    secret: &str,
    incident_id: &str,
    event: NoticeEvent,
    now: i64,
) -> Option<String> {
    if event == NoticeEvent::Close {
        return None;
    }
    let base = base?;
    let token = issue(secret, incident_id, now)?;
    let url = format!("{base}/a/{token}");
    display_url(&url).map(str::to_string)
}

pub fn display_url(url: &str) -> Option<&str> {
    if url.starts_with("https://")
        && url.len() <= 2048
        && !url.chars().any(|ch| ch.is_whitespace() || ch.is_control())
    {
        Some(url)
    } else {
        None
    }
}

pub fn acknowledge_line(url: &str) -> Option<String> {
    display_url(url).map(|url| format!("Acknowledge · {url}"))
}

/// Confirmation HTML. `post` is true after the operator submitted the form.
/// The page has no script, no remote asset, and does not echo the token.
pub fn page(kind: PageKind) -> String {
    let (heading, detail, form) = match kind {
        PageKind::Confirm => (
            "Acknowledge this incident?",
            "This confirms that one incident. It does not sign you in.",
            true,
        ),
        PageKind::Acknowledged => (
            "Acknowledged",
            "This incident is acknowledged. The link does nothing further.",
            false,
        ),
        PageKind::Unavailable => (
            "This link cannot acknowledge an incident",
            "It is expired, already used, or the incident is closed.",
            false,
        ),
    };
    let button = if form {
        "<form method=\"post\" action=\"\">\n<button type=\"submit\">Acknowledge</button>\n</form>\n"
    } else {
        ""
    };
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
         <meta name=\"referrer\" content=\"no-referrer\">\n\
         <meta name=\"robots\" content=\"noindex, nofollow\">\n\
         <title>{heading}</title>\n</head>\n<body>\n<h1>{heading}</h1>\n<p>{detail}</p>\n{button}</body>\n</html>\n"
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageKind {
    Confirm,
    Acknowledged,
    Unavailable,
}

fn usable_secret(secret: &str) -> bool {
    secret.len() >= 16 && !secret.chars().any(char::is_control)
}

fn incident_id_ok(id: &str) -> bool {
    (1..=80).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "ack-link-test-secret";

    #[test]
    fn a_token_acknowledges_only_its_incident_until_it_expires() {
        let now = 1_700_000_000_000;
        let token = issue(SECRET, "inc_fixture", now).unwrap();
        let grant = open(SECRET, &token, now).unwrap();
        assert_eq!(grant.incident_id, "inc_fixture");
        assert!(open(SECRET, &token, now + TTL_MS).is_some());
        assert!(open(SECRET, &token, now + TTL_MS + 1).is_none());
        assert!(open("another-secret-value", &token, now).is_none());
        let mut tampered = token.clone();
        tampered.pop();
        tampered.push('0');
        assert!(open(SECRET, &tampered, now).is_none());
        assert!(issue(SECRET, "Inc_Bad", now).is_none());
        assert!(issue("short", "inc_fixture", now).is_none());
        assert_ne!(open(SECRET, &token, now).unwrap().incident_id, "inc_other");
    }

    #[test]
    fn the_page_has_no_remote_request_and_get_would_only_show_a_form() {
        let html = page(PageKind::Confirm);
        assert!(html.contains("<form method=\"post\""));
        assert!(!html.contains("src="));
        assert!(!html.contains("http"));
        assert!(!html.contains("<script"));
        let done = page(PageKind::Acknowledged);
        assert!(!done.contains("<form"));
        assert!(ack_base("https://watchdog.example").is_some());
        assert!(ack_base("http://watchdog.example").is_none());
        assert!(ack_base("https://user:pw@watchdog.example").is_none());
        assert!(ack_base("https://watchdog.example/ack?x=1").is_none());
        let url = link_for(
            ack_base("https://watchdog.example").as_deref(),
            SECRET,
            "inc_fixture",
            NoticeEvent::Open,
            10,
        )
        .unwrap();
        assert!(url.starts_with("https://watchdog.example/a/"));
        assert!(link_for(
            ack_base("https://watchdog.example").as_deref(),
            SECRET,
            "inc_fixture",
            NoticeEvent::Close,
            10,
        )
        .is_none());
        assert!(link_for(None, SECRET, "inc_fixture", NoticeEvent::Open, 10).is_none());
    }
}
