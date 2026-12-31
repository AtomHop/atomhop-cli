//! Route scoring is independent of the clock and the transport. Only the
//! service's serialized commit path may publish a choice.
use crate::protocol::Path;
use serde::Serialize;
use std::{collections::HashMap, time::Duration};

pub const CHECK: u64 = 15;
pub const SWEEP: u64 = 60;
pub const TIMEOUT: Duration = Duration::from_secs(2);
pub const FANOUT: usize = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Sample {
    pub site: usize,
    pub ms: u32,
    pub ns: u32,
}
impl Sample {
    pub fn measured(site: usize, d: Duration) -> Option<Self> {
        (site < 2 && d < TIMEOUT).then_some(Self {
            site,
            ms: d.as_millis() as u32,
            ns: d.as_nanos() as u32,
        })
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Auto,
    Node(usize),
    Warp(usize),
}
impl Mode {
    pub fn allows(self, p: Path) -> bool {
        match self {
            Self::Auto => true,
            Self::Node(i) => p.index == i,
            Self::Warp(i) => p.index == i && p.warp,
        }
    }
}
#[derive(Default)]
struct Streak {
    site: usize,
    values: Vec<u32>,
}

#[derive(Default)]
pub struct Policy {
    protected_until: u64,
    last_health: Option<u64>,
    failures: u8,
    last_sweep: Option<u64>,
    wins: HashMap<Path, Streak>,
}
impl Policy {
    pub fn committed(&mut self, now: u64) {
        *self = Self {
            protected_until: now + SWEEP,
            ..Self::default()
        };
    }
    /// Returns true only after two separate failures of both targets.
    pub fn failed(&mut self, now: u64, ok: bool, offline: bool, business: bool) -> bool {
        if offline {
            return false;
        }
        if self.last_health.is_some_and(|last| now < last + CHECK) {
            return false;
        }
        self.last_health = Some(now);
        if ok || business {
            self.failures = 0;
            return false;
        }
        self.failures = self.failures.saturating_add(1);
        self.failures >= 2
    }
    pub fn sweep(
        &mut self,
        now: u64,
        current: Path,
        scores: &[(Path, Option<Sample>)],
    ) -> Option<Path> {
        if self.last_sweep.is_some_and(|last| now < last + SWEEP) {
            return None;
        }
        self.last_sweep = Some(now);
        let Some(active) = scores
            .iter()
            .find(|(p, _)| *p == current)
            .and_then(|(_, s)| *s)
        else {
            self.wins.clear();
            return None;
        };
        let mut old = std::mem::take(&mut self.wins);
        let mut ranked = vec![];
        for &(path, score) in scores {
            let Some(s) = score else { continue };
            if path == current || s.site != active.site || s.ns + 30_000_000 > active.ns {
                continue;
            }
            let mut run = old.remove(&path).unwrap_or_default();
            if run.site != s.site {
                run.values.clear();
                run.site = s.site
            }
            run.values.push(s.ns);
            if run.values.len() > 3 {
                run.values.remove(0);
            }
            if run.values.len() == 3 && now >= self.protected_until {
                let mut sorted = run.values.clone();
                sorted.sort_unstable();
                ranked.push(((sorted[1], path.warp, path.index), path));
            }
            self.wins.insert(path, run);
        }
        ranked.into_iter().min_by_key(|r| r.0).map(|(_, p)| p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: Path = Path {
        index: 0,
        warp: false,
    };
    const B: Path = Path {
        index: 1,
        warp: false,
    };
    const W: Path = Path {
        index: 0,
        warp: true,
    };
    fn t(ms: u32) -> Option<Sample> {
        Sample::measured(0, Duration::from_millis(ms as u64))
    }
    #[test]
    fn strict_deadline() {
        assert!(t(1999).is_some());
        assert!(t(2000).is_none());
    }
    #[test]
    fn threshold_independent_rounds_target_changes() {
        let mut p = Policy::default();
        let round = |b| [(A, t(100)), (B, t(b))];
        for (i, n) in [71, 70, 70, 71, 70, 70].into_iter().enumerate() {
            assert_eq!(p.sweep(i as u64 * 60, A, &round(n)), None);
            assert_eq!(p.sweep(i as u64 * 60 + 59, A, &round(69)), None);
        }
        assert_eq!(p.sweep(360, A, &round(70)), Some(B));
        assert_eq!(
            p.sweep(
                420,
                A,
                &[
                    (A, t(100)),
                    (
                        B,
                        Some(Sample {
                            site: 1,
                            ms: 1,
                            ns: 1_000_000
                        })
                    )
                ]
            ),
            None
        );
        assert_eq!(p.sweep(480, A, &round(70)), None);
    }
    #[test]
    fn fractional_threshold() {
        let mut p = Policy::default();
        for i in 0..4 {
            let a = Sample::measured(0, Duration::from_micros(100_001));
            let b = Sample::measured(0, Duration::from_micros(70_002));
            assert_eq!(p.sweep(i * 60, A, &[(A, a), (B, b)]), None);
        }
        for i in 4..7 {
            let a = Sample::measured(0, Duration::from_micros(100_001));
            let b = Sample::measured(0, Duration::from_micros(70_001));
            assert_eq!(p.sweep(i * 60, A, &[(A, a), (B, b)]), (i == 6).then_some(B));
        }
    }
    #[test]
    fn median_plain_and_order() {
        let mut p = Policy::default();
        for (i, (b, w)) in [(1, 100), (100, 10), (110, 100)].into_iter().enumerate() {
            let best = p.sweep(
                i as u64 * 60,
                A,
                &[(A, t(150)), (W, t(w)), (Path::plain(2), t(b)), (B, t(b))],
            );
            assert_eq!(best, (i == 2).then_some(B));
        }
        assert_eq!(
            p.sweep(180, A, &[(A, t(150)), (B, t(119)), (W, t(5))]),
            Some(W)
        );
    }
    #[test]
    fn failure_bypasses_hold_without_double_counting() {
        let mut p = Policy::default();
        p.committed(0);
        assert_eq!(p.protected_until, 60);
        assert!(!p.failed(1, false, false, false));
        assert!(!p.failed(15, false, false, false));
        assert!(!p.failed(16, false, true, false));
        assert!(p.failed(17, false, false, false));
        assert!(!p.failed(32, false, false, true));
        assert!(!p.failed(47, false, false, false));
        assert!(!p.failed(62, true, false, false));
        assert!(!p.failed(78, false, false, false));
        assert!(p.failed(93, false, false, false));
    }
    #[test]
    fn half_hour_jitter_and_recovery() {
        let mut p = Policy::default();
        for i in 0..=30 {
            assert!(
                p.sweep(
                    i * 60,
                    W,
                    &[(A, t(100 - (i * 13 % 30) as u32)), (W, t(100))]
                )
                .is_none()
            );
        }
        for i in 31..34 {
            assert_eq!(
                p.sweep(i * 60, W, &[(A, t(70)), (W, t(100))]),
                (i == 33).then_some(A)
            );
        }
    }
    #[test]
    fn manual_pin_is_not_a_fallback() {
        assert!(Mode::Node(0).allows(W) && Mode::Node(0).allows(A) && !Mode::Node(0).allows(B));
        assert!(Mode::Warp(0).allows(W) && !Mode::Warp(0).allows(A));
    }
}
