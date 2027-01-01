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
    delays: [u32; 3],
    length: u8,
}

impl Streak {
    fn record(&mut self, sample: Sample) -> Option<u32> {
        if self.site != sample.site {
            self.length = 0;
            self.site = sample.site;
        }
        self.delays.rotate_left(1);
        self.delays[2] = sample.ns;
        self.length = (self.length + 1).min(3);
        if self.length < 3 {
            return None;
        }
        let mut sorted = self.delays;
        sorted.sort_unstable();
        Some(sorted[1])
    }
}

#[derive(Default)]
pub struct Policy {
    protected_until: Duration,
    last_failure: Option<Duration>,
    failures: u8,
    last_sweep: Option<Duration>,
    wins: HashMap<Path, Streak>,
}
impl Policy {
    pub fn committed(&mut self, now: Duration) {
        *self = Self {
            protected_until: now + Duration::from_secs(SWEEP),
            ..Self::default()
        };
    }

    /// A success (including a secondary 204) breaks the failure streak. A
    /// failed check also invalidates the speed votes recorded before it.
    pub fn failed(&mut self, now: Duration, ok: bool) -> bool {
        if ok {
            self.failures = 0;
            self.last_failure = None;
            return false;
        }
        if self
            .last_failure
            .is_some_and(|last| now < last + Duration::from_secs(CHECK))
        {
            return self.failures >= 2;
        }
        self.last_failure = Some(now);
        self.wins.clear();
        self.failures = self.failures.saturating_add(1);
        self.failures >= 2
    }

    /// One comparable pair per candidate. Pair-specific references keep
    /// delayed batches independent. Never compare latencies across sites.
    pub fn vote(
        &mut self,
        now: Duration,
        current: Path,
        pairs: impl IntoIterator<Item = (Path, Sample, Sample)>,
    ) -> Option<(Path, Sample)> {
        if self
            .last_sweep
            .is_some_and(|last| now < last + Duration::from_secs(SWEEP))
        {
            return None;
        }
        if self
            .last_sweep
            .is_some_and(|last| now >= last + Duration::from_secs(2 * SWEEP))
        {
            self.wins.clear();
        }
        self.last_sweep = Some(now);
        let mut previous = std::mem::take(&mut self.wins);
        let mut best = None;
        for (path, reference, sample) in pairs {
            if path == current
                || reference.site != sample.site
                || reference.ns.saturating_sub(sample.ns) < 30_000_000
                || self.wins.contains_key(&path)
            {
                continue;
            }
            let mut run = previous.remove(&path).unwrap_or_default();
            let median = run.record(sample);
            self.wins.insert(path, run);
            if let Some(median) = median
                && now >= self.protected_until
            {
                let rank = (sample.site, median, path.warp, path.index);
                if best.as_ref().is_none_or(|(old, _, _)| rank < *old) {
                    best = Some((rank, path, sample));
                }
            }
        }
        best.map(|(_, p, sample)| (p, sample))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn seconds(t: u64) -> Duration {
        Duration::from_secs(t)
    }
    impl Policy {
        fn sweep(
            &mut self,
            now: u64,
            current: Path,
            scores: &[(Path, Option<Sample>)],
        ) -> Option<Path> {
            let reference = scores.iter().find(|x| x.0 == current).and_then(|x| x.1);
            self.vote(
                seconds(now),
                current,
                scores
                    .iter()
                    .filter_map(|&(p, s)| Some((p, reference?, s?))),
            )
            .map(|v| v.0)
        }
    }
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
        p.committed(seconds(0));
        assert_eq!(p.protected_until, seconds(60));
        assert!(!p.failed(seconds(1), false));
        assert!(!p.failed(seconds(15), false));
        assert!(p.failed(seconds(16), false));
        assert!(p.failed(seconds(16), false));
        assert!(!p.failed(seconds(17), true));
        assert!(!p.failed(seconds(32), false));
        assert!(!p.failed(seconds(47), true));
        assert!(!p.failed(seconds(62), false));
        assert!(p.failed(seconds(77), false));
    }
    #[test]
    fn primary_votes_win_before_latency_and_failure_clears_leads() {
        let mut p = Policy::default();
        let alt = |ms| Sample::measured(1, Duration::from_millis(ms)).unwrap();
        let pairs = [(B, alt(150), alt(1)), (W, t(160).unwrap(), t(120).unwrap())];
        for i in 0..2 {
            assert_eq!(p.vote(seconds(i * 60), A, pairs), None);
        }
        assert!(!p.failed(seconds(70), false));
        assert!(!p.failed(seconds(85), true));
        for i in 2..4 {
            assert_eq!(p.vote(seconds(i * 60), A, pairs), None);
        }
        assert_eq!(p.vote(seconds(240), A, pairs), Some((W, t(120).unwrap())));
        assert_eq!(p.vote(seconds(300), A, [pairs[0]]), Some((B, alt(1))));
    }
    #[test]
    fn no_early_vote_or_failure_from_rounded_clocks() {
        let mut p = Policy::default();
        let base = Duration::from_millis(991);
        let pairs = [(B, t(100).unwrap(), t(70).unwrap())];
        assert_eq!(p.vote(base, A, pairs), None);
        assert_eq!(p.vote(seconds(60), A, pairs), None);
        assert_eq!(p.vote(base + seconds(60), A, pairs), None);
        assert_eq!(p.vote(seconds(120), A, pairs), None);
        assert_eq!(
            p.vote(base + seconds(120), A, pairs),
            Some((B, t(70).unwrap()))
        );
        assert!(!p.failed(base, false));
        assert!(!p.failed(seconds(15), false));
        assert!(p.failed(base + seconds(15), false));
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
    fn missing_sweep_breaks_a_streak() {
        let mut policy = Policy::default();
        for i in [0, 60, 180, 240, 300] {
            assert_eq!(
                policy.sweep(i, A, &[(A, t(100)), (B, t(70))]),
                (i == 300).then_some(B)
            );
        }
    }
    #[test]
    fn manual_pin_is_not_a_fallback() {
        assert!(Mode::Node(0).allows(W) && Mode::Node(0).allows(A) && !Mode::Node(0).allows(B));
        assert!(Mode::Warp(0).allows(W) && !Mode::Warp(0).allows(A));
    }
}
