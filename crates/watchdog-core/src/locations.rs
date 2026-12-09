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
/// Kept so older summaries can be recognized. New results use [`REGIONAL`].
pub const DISAGREEMENT: &str = "location_disagreement";

/// One failure and at least one pass, short of the failure quorum.
pub const REGIONAL: &str = "location_regional";

/// This location failed and no other location gave a conclusive answer.
pub const UNCONFIRMED: &str = "location_unconfirmed";

/// Unconfirmed cycles that must already be recorded before the next one pages.
pub const UNCONFIRMED_HOLD: i64 = 2;

/// What the previous cycle concluded about an unconfirmed local failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PriorLocation {
    None,
    /// `consecutive_unknowns` already stored for this unconfirmed failure.
    Holding(i64),
    /// The bounded hold already elapsed and the failure is paging.
    Paging,
}

/// The previous cycle's location label, from the stored summary.
pub fn prior_location(
    status: crate::domain::MonitorStatus,
    unknowns: i64,
    reason: Option<&str>,
) -> PriorLocation {
    let marked = reason.is_some_and(|text| text.contains(UNCONFIRMED));
    if !marked {
        return PriorLocation::None;
    }
    if status == crate::domain::MonitorStatus::Unknown {
        PriorLocation::Holding(unknowns)
    } else if status == crate::domain::MonitorStatus::Down {
        PriorLocation::Paging
    } else {
        PriorLocation::None
    }
}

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
/// Unavailable and inconclusive observers are not failures and are not
/// passes. One pass does not erase a failure quorum that has already been
/// met. `prior` carries the unconfirmed hold from earlier cycles.
pub fn weigh(
    local: &CheckResult,
    answers: &[Option<MonitorStatus>],
    setting: i64,
    prior: PriorLocation,
) -> CheckResult {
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
    let downs = 1 + failed;
    let needed = quorum(setting, answers.len());
    let counts =
        format!("Other locations: {failed} failed, {passed} passed, {silent} gave no answer.");
    if downs >= needed {
        let mut confirmed = local.clone();
        confirmed.summary = format!("{} {counts}", local.summary.trim_end());
        return confirmed;
    }
    if passed > 0 {
        return check_result(
            MonitorStatus::Degraded,
            Some(REGIONAL),
            format!(
                "Failed from this location ({}) and the failure quorum was not met. {counts}",
                local.error_class.as_deref().unwrap_or("down")
            ),
            None,
            local.observed_version.clone(),
        );
    }
    let page = matches!(prior, PriorLocation::Paging)
        || matches!(prior, PriorLocation::Holding(seen) if seen >= UNCONFIRMED_HOLD);
    if page {
        return check_result(
            MonitorStatus::Down,
            Some(UNCONFIRMED),
            format!(
                "Unconfirmed failure from this location ({UNCONFIRMED}). The other locations did not confirm it. {counts}"
            ),
            local.latency_ms,
            local.observed_version.clone(),
        );
    }
    check_result(
        MonitorStatus::Unknown,
        Some(UNCONFIRMED),
        format!(
            "Unconfirmed local failure ({UNCONFIRMED}). Waiting for another location. {counts}"
        ),
        local.latency_ms,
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

    fn seen(answers: &[Option<MonitorStatus>], setting: i64) -> CheckResult {
        weigh(&down(), answers, setting, PriorLocation::None)
    }

    #[test]
    fn a_failure_stands_when_enough_locations_fail_and_says_how_many() {
        let confirmed = seen(&[Some(Down), Some(Healthy)], 0);
        assert_eq!(confirmed.status, Down);
        assert_eq!(confirmed.error_class.as_deref(), Some("http_status"));
        assert_eq!(confirmed.latency_ms, Some(40));
        assert_eq!(
            confirmed.summary,
            "HTTP 503. Other locations: 1 failed, 1 passed, 0 gave no answer."
        );
    }

    #[test]
    fn one_pass_does_not_veto_two_failures() {
        let confirmed = seen(&[Some(Down), Some(Healthy)], 2);
        assert_eq!(confirmed.status, Down);
        assert_eq!(confirmed.error_class.as_deref(), Some("http_status"));
    }

    #[test]
    fn a_failure_that_only_this_location_sees_is_regional() {
        let mut local = down();
        local.observed_version = Some("1.2.3".into());
        let regional = weigh(
            &local,
            &[Some(Healthy), Some(Degraded)],
            0,
            PriorLocation::None,
        );
        assert_eq!(regional.status, Degraded);
        assert_eq!(regional.error_class.as_deref(), Some(REGIONAL));
        assert_eq!(regional.latency_ms, None);
        assert_eq!(regional.observed_version.as_deref(), Some("1.2.3"));
    }

    #[test]
    fn three_locations_follow_the_quorum_table() {
        let cases = [
            ([Some(Down), Some(Down)], Down, "http_status"),
            ([Some(Down), Some(Healthy)], Down, "http_status"),
            ([Some(Down), None], Down, "http_status"),
            ([Some(Healthy), Some(Healthy)], Degraded, REGIONAL),
            ([Some(Healthy), None], Degraded, REGIONAL),
            ([None, None], Unknown, UNCONFIRMED),
            ([Some(Unknown), Some(Misconfigured)], Unknown, UNCONFIRMED),
        ];
        for (answers, status, class) in cases {
            let result = seen(&answers, 2);
            assert_eq!(result.status, status, "{answers:?}");
            assert_eq!(result.error_class.as_deref(), Some(class), "{answers:?}");
        }
    }

    #[test]
    fn an_unconfirmed_failure_pages_only_after_the_hold_and_stays_unconfirmed() {
        let quiet = seen(&[None, None], 2);
        assert_eq!(quiet.status, Unknown);
        let held = weigh(&down(), &[None, None], 2, PriorLocation::Holding(1));
        assert_eq!(held.status, Unknown);
        let page = weigh(&down(), &[None, None], 2, PriorLocation::Holding(2));
        assert_eq!(page.status, Down);
        assert_eq!(page.error_class.as_deref(), Some(UNCONFIRMED));
        assert!(page.summary.contains(UNCONFIRMED));
        let stays = weigh(&down(), &[None, None], 2, PriorLocation::Paging);
        assert_eq!(stays.status, Down);
        assert_eq!(stays.error_class.as_deref(), Some(UNCONFIRMED));
    }

    #[test]
    fn a_stricter_quorum_needs_more_locations_to_fail() {
        let answers = [Some(Down), Some(Healthy), Some(Healthy)];
        assert_eq!(seen(&answers, 2).status, Down);
        assert_eq!(seen(&answers, 3).status, Degraded);
        assert_eq!(seen(&answers, 0).status, Degraded);
        let all = [Some(Down), Some(Down), Some(Down)];
        assert_eq!(seen(&all, 4).status, Down);
    }
}
