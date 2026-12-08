//! Checking from more than one place.
//!
//! A check that fails here can be repeated from other locations before it
//! counts. On Cloudflare the other locations are Durable Objects created with
//! location hints; on the native runtime they are peer instances. Both are
//! asked by monitor id, never by URL, so a location only probes what its own
//! catalog and configuration name.

use crate::domain::{check_result, CheckResult, MonitorStatus};
use crate::url_policy::{assert_probe_url, UrlPolicy};

/// The location hints Cloudflare accepts for a Durable Object.
pub const LOCATION_HINTS: [&str; 9] = [
    "wnam", "enam", "sam", "weur", "eeur", "apac", "oc", "afr", "me",
];

/// The most other locations one instance asks.
pub const MAX_LOCATIONS: usize = 4;

/// A peer token shorter than this is treated as unset.
pub const MIN_PEER_TOKEN_BYTES: usize = 32;

/// The error class of a passing result that the first location disagreed with.
pub const DISAGREEMENT: &str = "location_disagreement";

fn entries(raw: &str) -> impl Iterator<Item = &str> {
    raw.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
}

/// The usable hints of `PROBE_LOCATIONS`, without repeats. A name Cloudflare
/// does not know is dropped.
pub fn location_hints(raw: &str) -> Vec<&'static str> {
    let mut hints: Vec<&'static str> = Vec::new();
    for item in entries(raw) {
        let known = LOCATION_HINTS
            .iter()
            .find(|hint| hint.eq_ignore_ascii_case(item));
        if let Some(hint) = known {
            if !hints.contains(hint) && hints.len() < MAX_LOCATIONS {
                hints.push(hint);
            }
        }
    }
    hints
}

/// The usable base URLs of `PROBE_PEERS`, without a trailing slash and
/// without repeats. A peer URL passes the rules of a probe URL: HTTPS on the
/// default port to a public host, unless the private-network profile is on.
pub fn probe_peers(raw: &str, private_network: bool) -> Vec<String> {
    let mut peers: Vec<String> = Vec::new();
    for item in entries(raw) {
        let Some(host) = url::Url::parse(item)
            .ok()
            .and_then(|url| url.host_str().map(str::to_string))
        else {
            continue;
        };
        let policy = UrlPolicy {
            allow_hosts: &[host.as_str()],
            private_network,
        };
        let Ok(url) = assert_probe_url(item, policy) else {
            continue;
        };
        if url.query().is_some() || url.fragment().is_some() {
            continue;
        }
        let base = url.as_str().trim_end_matches('/').to_string();
        if !peers.contains(&base) && peers.len() < MAX_LOCATIONS {
            peers.push(base);
        }
    }
    peers
}

/// A usable `PROBE_PEER_TOKEN`, or `None`.
pub fn peer_token(raw: &str) -> Option<&str> {
    let token = raw.trim();
    (token.len() >= MIN_PEER_TOKEN_BYTES).then_some(token)
}

/// How many locations must fail before a failure counts, out of this one and
/// `others`. `setting` is `PROBE_QUORUM`; zero or less asks for a majority.
pub fn quorum(setting: i64, others: usize) -> usize {
    let all = others + 1;
    if setting <= 0 {
        all / 2 + 1
    } else {
        (setting as usize).min(all)
    }
}

/// Whether a failure here is worth asking the other locations about: there
/// are some, and this location alone does not make the quorum.
pub fn needs_confirmation(result: &CheckResult, setting: i64, others: usize) -> bool {
    result.status == MonitorStatus::Down && others > 0 && quorum(setting, others) > 1
}

/// The result that counts for a check that failed here, given what the other
/// locations answered. `None` is a location that gave no answer.
///
/// A location that gave no answer, or could not tell, counts toward the
/// failure. Otherwise losing the other locations would hide a real outage.
pub fn weigh(local: &CheckResult, answers: &[Option<MonitorStatus>], setting: i64) -> CheckResult {
    let failed = answers
        .iter()
        .filter(|answer| **answer == Some(MonitorStatus::Down))
        .count();
    let passed = answers
        .iter()
        .filter(|answer| {
            matches!(
                answer,
                Some(MonitorStatus::Healthy | MonitorStatus::Degraded)
            )
        })
        .count();
    let silent = answers.len() - failed - passed;
    if 1 + failed + silent >= quorum(setting, answers.len()) {
        let mut confirmed = local.clone();
        confirmed.summary = format!(
            "{} Other locations: {failed} failed, {passed} passed, {silent} gave no answer.",
            local.summary.trim_end()
        );
        return confirmed;
    }
    check_result(
        MonitorStatus::Healthy,
        Some(DISAGREEMENT),
        format!(
            "Failed from this location ({}) and passed from {passed} of {} other locations.",
            local.error_class.as_deref().unwrap_or("down"),
            answers.len()
        ),
        None,
        local.observed_version.clone(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use MonitorStatus::{Degraded, Down, Healthy, Misconfigured, Unknown};

    fn down() -> CheckResult {
        check_result(Down, Some("http_status"), "HTTP 503.", Some(40), None)
    }

    #[test]
    fn only_known_hints_are_kept_once_each_and_at_most_four() {
        assert_eq!(location_hints(""), Vec::<&str>::new());
        assert_eq!(
            location_hints(" weur , ENAM,apac "),
            ["weur", "enam", "apac"]
        );
        assert_eq!(location_hints("weur,moon,weur,,oc"), ["weur", "oc"]);
        assert_eq!(
            location_hints("wnam,enam,sam,weur,eeur,apac"),
            ["wnam", "enam", "sam", "weur"]
        );
    }

    #[test]
    fn a_peer_is_a_public_https_base_url_unless_the_private_profile_is_on() {
        assert_eq!(
            probe_peers(
                "https://watch-eu.example.com/, https://watch-us.example.com/base/",
                false
            ),
            [
                "https://watch-eu.example.com",
                "https://watch-us.example.com/base"
            ]
        );
        for refused in [
            "http://watch.example.com",
            "https://127.0.0.1",
            "https://localhost",
            "https://169.254.169.254",
            "https://watch.example.com:8443",
            "https://user:secret@watch.example.com",
            "https://watch.example.com/?token=1",
            "watch.example.com",
            "ftp://watch.example.com",
        ] {
            assert!(probe_peers(refused, false).is_empty(), "{refused}");
        }
        assert_eq!(
            probe_peers("http://127.0.0.1:8080,http://10.0.0.5:9000/", true),
            ["http://127.0.0.1:8080", "http://10.0.0.5:9000"]
        );
        // A repeated peer is asked once, and no more than four are kept.
        assert_eq!(
            probe_peers("https://a.example.com,https://a.example.com/", false).len(),
            1
        );
        let many = (0..6)
            .map(|index| format!("https://peer{index}.example.com"))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(probe_peers(&many, false).len(), MAX_LOCATIONS);
    }

    #[test]
    fn a_short_peer_token_is_no_token() {
        assert_eq!(peer_token(""), None);
        assert_eq!(peer_token("short"), None);
        let token = "p".repeat(MIN_PEER_TOKEN_BYTES);
        assert_eq!(peer_token(&format!("  {token} ")), Some(token.as_str()));
    }

    #[test]
    fn the_default_quorum_is_a_majority_of_all_locations() {
        assert_eq!(quorum(0, 0), 1);
        assert_eq!(quorum(0, 1), 2);
        assert_eq!(quorum(0, 2), 2);
        assert_eq!(quorum(0, 3), 3);
        assert_eq!(quorum(0, 4), 3);
        assert_eq!(quorum(-1, 2), 2);
        // A setting is capped at the number of locations there are.
        assert_eq!(quorum(1, 3), 1);
        assert_eq!(quorum(4, 3), 4);
        assert_eq!(quorum(9, 2), 3);
    }

    #[test]
    fn only_a_failure_that_one_location_cannot_decide_is_confirmed() {
        assert!(needs_confirmation(&down(), 0, 2));
        assert!(!needs_confirmation(&down(), 0, 0));
        assert!(!needs_confirmation(&down(), 1, 2));
        for status in [Healthy, Degraded, Unknown, Misconfigured] {
            let result = check_result(status, None, "x", None, None);
            assert!(!needs_confirmation(&result, 0, 2), "{status:?}");
        }
    }

    #[test]
    fn a_failure_stands_when_enough_locations_fail_and_says_how_many() {
        let confirmed = weigh(&down(), &[Some(Down), Some(Healthy)], 0);
        assert_eq!(confirmed.status, Down);
        assert_eq!(confirmed.error_class.as_deref(), Some("http_status"));
        assert_eq!(confirmed.latency_ms, Some(40));
        assert_eq!(
            confirmed.summary,
            "HTTP 503. Other locations: 1 failed, 1 passed, 0 gave no answer."
        );
    }

    #[test]
    fn a_failure_that_only_this_location_sees_does_not_count() {
        let mut local = down();
        local.observed_version = Some("1.2.3".into());
        let overruled = weigh(&local, &[Some(Healthy), Some(Degraded)], 0);
        assert_eq!(overruled.status, Healthy);
        assert_eq!(overruled.error_class.as_deref(), Some(DISAGREEMENT));
        assert_eq!(overruled.latency_ms, None);
        assert_eq!(overruled.observed_version.as_deref(), Some("1.2.3"));
        assert_eq!(
            overruled.summary,
            "Failed from this location (http_status) and passed from 2 of 2 other locations."
        );
    }

    #[test]
    fn a_location_that_does_not_answer_counts_toward_the_failure() {
        for silent in [None, Some(Unknown), Some(Misconfigured)] {
            // Two of three must fail: this one did, and the silent one may have.
            let stands = weigh(&down(), &[silent, Some(Healthy)], 0);
            assert_eq!(stands.status, Down, "{silent:?}");
            assert!(stands
                .summary
                .ends_with("0 failed, 1 passed, 1 gave no answer."));
        }
        // With no answer at all the result is what it was without locations.
        assert_eq!(weigh(&down(), &[None, None, None], 0).status, Down);
    }

    #[test]
    fn a_stricter_quorum_needs_more_locations_to_fail() {
        let answers = [Some(Down), Some(Healthy), Some(Healthy)];
        assert_eq!(weigh(&down(), &answers, 2).status, Down);
        assert_eq!(weigh(&down(), &answers, 3).status, Healthy);
        assert_eq!(weigh(&down(), &answers, 0).status, Healthy);
        let all = [Some(Down), Some(Down), Some(Down)];
        assert_eq!(weigh(&down(), &all, 4).status, Down);
    }
}
