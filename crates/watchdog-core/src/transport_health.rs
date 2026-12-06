//! Passive notification health. Missing traffic is never a failure signal.

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Health {
    Healthy,
    Degraded,
    Unavailable,
    #[default]
    Unverified,
    Disabled,
    ConfigurationError,
}

impl Health {
    pub fn is_failure(self) -> bool {
        matches!(
            self,
            Self::Degraded | Self::Unavailable | Self::ConfigurationError
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Observation {
    pub health: Health,
    pub reason: &'static str,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Episode {
    pub started_at: Option<i64>,
    pub opened: bool,
    pub failing_samples: u32,
    pub healthy_samples: u32,
    #[serde(default)]
    pub critical_samples: u32,
    #[serde(default)]
    pub critical_notified: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Notice {
    Degraded,
    Critical,
    Recovered,
}

impl Episode {
    pub fn observe(&mut self, health: Health, now: i64, open_after: u32) -> Option<Notice> {
        match health {
            Health::Disabled => *self = Self::default(),
            Health::Unverified => {
                self.healthy_samples = 0;
                if !self.opened {
                    *self = Self::default();
                }
            }
            Health::Healthy => {
                self.failing_samples = 0;
                if !self.opened {
                    *self = Self::default();
                } else {
                    self.healthy_samples = self.healthy_samples.saturating_add(1);
                    if self.healthy_samples >= 2 {
                        return Some(Notice::Recovered);
                    }
                }
            }
            _ => {
                self.healthy_samples = 0;
                self.failing_samples = self.failing_samples.saturating_add(1);
                self.started_at.get_or_insert(now);
                if !self.opened && self.failing_samples >= open_after {
                    return Some(Notice::Degraded);
                }
            }
        }
        None
    }

    pub fn record_notice(&mut self, notice: Notice) {
        match notice {
            Notice::Degraded => self.opened = true,
            Notice::Critical => {
                self.opened = true;
                self.critical_notified = true;
            }
            Notice::Recovered => *self = Self::default(),
        }
    }

    pub fn observe_capacity(
        &mut self,
        health: Health,
        critical: bool,
        now: i64,
        open_after: u32,
    ) -> Option<Notice> {
        let notice = self.observe(health, now, open_after);
        if !critical {
            self.critical_samples = 0;
            return notice;
        }
        self.critical_samples = self.critical_samples.saturating_add(1);
        if notice == Some(Notice::Degraded)
            || (self.opened && !self.critical_notified && self.critical_samples >= open_after)
        {
            return Some(Notice::Critical);
        }
        notice
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Capacity {
    pub used: u64,
    pub limit: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CapacityLevel {
    Warning,
    Critical,
}

impl Capacity {
    pub fn level(self, warn: u64, critical: u64) -> Option<CapacityLevel> {
        if self.limit == 0 {
            return None;
        }
        let percent = u128::from(self.used) * 100;
        if percent >= u128::from(self.limit) * u128::from(critical) {
            Some(CapacityLevel::Critical)
        } else if percent >= u128::from(self.limit) * u128::from(warn) {
            Some(CapacityLevel::Warning)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_quiet_or_disabled_transport_does_not_open_an_incident() {
        let mut episode = Episode::default();
        for i in 0..10 {
            assert_eq!(episode.observe(Health::Unverified, i, 3), None);
        }
        assert_eq!(episode.observe(Health::Unavailable, 10, 3), None);
        assert_eq!(episode.observe(Health::Disabled, 11, 3), None);
        assert_eq!(episode, Episode::default());
    }

    #[test]
    fn an_episode_keeps_one_notice_pending_until_independent_delivery_is_queued() {
        let mut episode = Episode::default();
        assert_eq!(episode.observe(Health::Degraded, 1, 3), None);
        assert_eq!(episode.observe(Health::Unavailable, 2, 3), None);
        assert_eq!(
            episode.observe(Health::Unavailable, 3, 3),
            Some(Notice::Degraded)
        );
        assert_eq!(
            episode.observe(Health::Degraded, 4, 3),
            Some(Notice::Degraded)
        );
        episode.record_notice(Notice::Degraded);
        assert_eq!(episode.observe(Health::Degraded, 5, 3), None);
        assert_eq!(episode.observe(Health::Healthy, 6, 3), None);
        assert_eq!(episode.observe(Health::Unverified, 7, 3), None);
        assert_eq!(episode.observe(Health::Healthy, 8, 3), None);
        assert_eq!(
            episode.observe(Health::Healthy, 9, 3),
            Some(Notice::Recovered)
        );
        episode.record_notice(Notice::Recovered);
        assert_eq!(episode.observe(Health::Healthy, 10, 3), None);
    }

    #[test]
    fn capacity_thresholds_use_the_hard_journal_limit() {
        let journal = |used| Capacity { used, limit: 128 };
        assert_eq!(journal(64).level(80, 95), None);
        assert_eq!(journal(102).level(80, 95), None);
        assert_eq!(journal(103).level(80, 95), Some(CapacityLevel::Warning));
        assert_eq!(journal(121).level(80, 95), Some(CapacityLevel::Warning));
        assert_eq!(journal(122).level(80, 95), Some(CapacityLevel::Critical));
    }

    #[test]
    fn a_capacity_episode_escalates_once_after_sustained_critical_pressure() {
        let mut episode = Episode::default();
        let mut observe = |sample, critical| {
            let notice = episode.observe_capacity(Health::Degraded, critical, sample, 2);
            if let Some(notice) = notice {
                episode.record_notice(notice);
            }
            notice
        };
        assert_eq!(observe(1, false), None);
        assert_eq!(observe(2, false), Some(Notice::Degraded));
        assert_eq!(observe(3, true), None);
        assert_eq!(observe(4, false), None);
        assert_eq!(observe(5, true), None);
        assert_eq!(observe(6, true), Some(Notice::Critical));
        assert_eq!(observe(7, true), None);
        assert_eq!(episode.observe_capacity(Health::Healthy, false, 8, 2), None);
        assert_eq!(
            episode.observe_capacity(Health::Healthy, false, 9, 2),
            Some(Notice::Recovered)
        );
    }
}
