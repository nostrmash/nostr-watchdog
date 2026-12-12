use regex::Regex;
use std::sync::OnceLock;

fn compile(patterns: &[&str]) -> Vec<Regex> {
    patterns
        .iter()
        .map(|pattern| Regex::new(pattern).expect("redaction pattern"))
        .collect()
}

/// nsec, npub, bearer tokens, authorization assignments, and URL userinfo.
/// A long hex string is deliberately absent: etags and release ids use those.
fn credential_patterns() -> &'static [Regex] {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        compile(&[
            r"(?i)nsec1[0-9a-z]+",
            r"(?i)npub1[0-9a-z]+",
            r"(?i)bearer\s+\S+",
            r"(?i)\b(?:token|secret|password|authorization)\b\s*[:=]\s*\S+",
            r"(?i)[a-z]+://[^/\s:@]+:[^/\s@]+@",
        ])
    })
}

fn patterns() -> &'static [Regex] {
    static PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let mut all = credential_patterns().to_vec();
        all.extend(compile(&[r"(?i)[a-f0-9]{32,}"]));
        all
    })
}

/// Whether persisted vendor state would keep a credential.
///
/// Alert text uses [`sanitize_text`], which also removes long hex strings.
/// Stored etags and parsed feeds use this narrower check so a normal etag
/// is kept and a token, `nsec`, or authorization header is not.
pub fn contains_credential(value: &str) -> bool {
    let flat = value.split_whitespace().collect::<Vec<_>>().join(" ");
    credential_patterns()
        .iter()
        .any(|pattern| pattern.is_match(&flat))
}

pub fn sanitize_text(value: &str, max: usize) -> String {
    let mut text = value.split_whitespace().collect::<Vec<_>>().join(" ");
    for pattern in patterns() {
        text = pattern.replace_all(&text, "[redacted]").into_owned();
    }
    if text.chars().count() > max {
        let mut truncated: String = text.chars().take(max.saturating_sub(1)).collect();
        truncated.push('…');
        return truncated;
    }
    text
}

pub fn safe_version(value: Option<&str>) -> Option<String> {
    let trimmed = value?.trim();
    if (1..=40).contains(&trimmed.len())
        && trimmed
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '+' | '-'))
        && !contains_credential(trimmed)
    {
        Some(trimmed.to_string())
    } else {
        None
    }
}

pub fn redact_log_key(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    [
        "token",
        "secret",
        "nsec",
        "authorization",
        "password",
        "seed",
        "api_key",
        "api-key",
        "apikey",
        "credential",
        "cookie",
        "push",
    ]
    .iter()
    .any(|needle| key.contains(needle))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NSEC: &str = "nsec1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
    const NPUB: &str = "npub1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq";
    const TOKEN: &str = "ghp_WatchdogVendorTokenMustNotLeak";

    #[test]
    fn alert_text_drops_nsec_tokens_and_authorization_headers() {
        let text = sanitize_text(
            &format!(
                "down\nAuthorization: Bearer {TOKEN}\n{NSEC}\n{NPUB}\ntoken={TOKEN}\nhttps://user:{TOKEN}@example.test/path"
            ),
            500,
        );
        assert!(!text.contains("nsec1"), "{text}");
        assert!(!text.contains("npub1"), "{text}");
        assert!(!text.contains(TOKEN), "{text}");
        assert!(!text.contains("Authorization"), "{text}");
        assert!(!text.contains("user:"), "{text}");
        assert!(text.contains("[redacted]"));
    }

    #[test]
    fn truncation_happens_after_the_secret_is_removed() {
        let text = sanitize_text(&format!("{NSEC} {}", "word ".repeat(80)), 40);
        assert!(!text.contains("nsec1"));
        assert!(text.ends_with('…'));
        assert!(text.chars().count() <= 40);
    }

    #[test]
    fn log_keys_for_credentials_are_redacted() {
        for key in [
            "Authorization",
            "GITHUB_TOKEN",
            "nsec",
            "api-key",
            "set-cookie",
            "password",
            "push_token",
        ] {
            assert!(redact_log_key(key), "{key}");
        }
        for key in ["monitor_id", "status", "latency_ms", "etag"] {
            assert!(!redact_log_key(key), "{key}");
        }
    }

    #[test]
    fn credential_detection_keeps_a_normal_etag_and_release() {
        assert!(!contains_credential(r#"W/"0123456789abcdef""#));
        assert!(!contains_credential(
            r#"{"tag":"v1.2.3","url":"https://github.com/getAlby/hub/releases/tag/v1.2.3"}"#
        ));
        assert!(contains_credential(&format!(
            "Authorization: Bearer {TOKEN}"
        )));
        assert!(contains_credential(NSEC));
        assert!(contains_credential(&format!(
            "https://user:{TOKEN}@github.com/x"
        )));
        assert_eq!(safe_version(Some("v1.2.3")).as_deref(), Some("v1.2.3"));
        assert_eq!(safe_version(Some("nsec1qqqq")), None);
        assert_eq!(safe_version(None), None);
    }
}
