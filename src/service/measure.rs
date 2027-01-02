//! Per-round probe scheduling. Keep the sixth slot available for a health
//! check even when secondary targets or late batches take a long time.
use super::{Config, Decision, Gateway};
use crate::{
    probe,
    protocol::{Path, ProbeSetup},
    selection::{FANOUT, Sample, TIMEOUT},
    target::Target,
};
use futures_util::{
    FutureExt, StreamExt,
    future::{BoxFuture, WeakShared},
    stream,
};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{Semaphore, oneshot},
    time::{Instant, timeout},
};

const MAX_GAP: Duration = Duration::from_secs(30);

/// Give each protocol a chance in the first wave of its ingress. Only change
/// dispatch order, never the member set, persisted preference or tie break.
pub(super) fn startup_order(cfg: &Config, paths: &mut Vec<Path>) {
    if paths.len() <= FANOUT {
        return;
    }
    let warp = paths[0].warp;
    let mut seen = std::collections::HashSet::new();
    let mut first = Vec::with_capacity(FANOUT);
    paths.retain(|p| {
        if p.warp == warp && first.len() < FANOUT && seen.insert(cfg.nodes[p.index].kind) {
            first.push(*p);
            false
        } else {
            true
        }
    });
    // Keep a slot for an eligible server that can start without DNS.
    // If the wave already has one, preserve the original dispatch order.
    let literal = |p: &Path| p.warp == warp && cfg.nodes[p.index].addr.ip().is_some();
    let spare = FANOUT - first.len();
    if spare > 0
        && !first.iter().chain(paths.iter().take(spare)).any(literal)
        && let Some(index) = paths.iter().position(literal)
    {
        paths[spare - 1..=index].rotate_right(1);
    }
    paths.splice(..0, first);
}

#[derive(Clone, Copy, Debug)]
struct Timed {
    score: Sample,
    at: Instant,
}

#[derive(Clone, Copy, Debug)]
struct Reading {
    path: Path,
    main: Option<Timed>,
    alternate: Option<Timed>,
}
impl Reading {
    fn best(&self) -> Option<Timed> {
        self.main.or(self.alternate)
    }
    fn comparison(&self, other: &Self) -> Option<(Sample, Sample)> {
        [
            self.main.zip(other.main),
            self.alternate.zip(other.alternate),
        ]
        .into_iter()
        .flatten()
        .find(|(a, b)| !too_late(*a, *b))
        .map(|(a, b)| (a.score, b.score))
    }
    fn needs_repeat(&self, other: &Self) -> bool {
        if other.best().is_none() {
            return false;
        }
        if let Some((a, b)) = self.best().zip(other.best())
            && too_late(a, b)
        {
            return true;
        }
        self.comparison(other).is_none()
            && self
                .alternate
                .zip(other.alternate)
                .is_some_and(|(a, b)| too_late(a, b))
    }
}
fn too_late(a: Timed, b: Timed) -> bool {
    a.at.max(b.at).duration_since(a.at.min(b.at)) > MAX_GAP
}

pub(super) struct Scores {
    pub readings: Vec<(Path, Option<Sample>)>,
    pub pairs: Vec<(Path, Sample, Sample)>,
}

impl Scores {
    fn push(&mut self, current: Reading, candidate: Reading) {
        self.readings
            .push((candidate.path, candidate.best().map(|v| v.score)));
        if let Some((reference, sample)) = current.comparison(&candidate) {
            self.pairs.push((candidate.path, reference, sample));
        }
    }
}

// Only the active path can be requested both by health and a ranking
// pass. Weak handles share concurrent work but never cache a completed vote.
type Pending = WeakShared<BoxFuture<'static, Option<Timed>>>;
pub(super) struct Probes {
    gateway: Arc<Gateway>,
    active: Option<Path>,
    slots: Arc<Semaphore>,
    setup: ProbeSetup,
    pending: Mutex<[Option<Pending>; 2]>,
}

impl Probes {
    pub fn new(gateway: Arc<Gateway>, active: Option<Path>, slots: Arc<Semaphore>) -> Arc<Self> {
        Arc::new(Self {
            gateway,
            active,
            slots,
            setup: ProbeSetup::default(),
            pending: Mutex::new([None, None]),
        })
    }

    async fn one(&self, p: Path, site: usize) -> Option<Timed> {
        let g = self.gateway.clone();
        let slots = self.slots.clone();
        if Some(p) != self.active {
            return request(g, slots, p, site).await;
        }
        let job = {
            let mut pending = self.pending.lock().unwrap();
            match pending[site].as_ref().and_then(WeakShared::upgrade) {
                Some(shared) => shared,
                None => {
                    let task = request(g, slots, p, site).boxed().shared();
                    pending[site] = task.downgrade();
                    task
                }
            }
        };
        job.await
    }
    pub async fn measure(&self, p: Path) -> Option<Sample> {
        if self.active.is_some() {
            return self.read(p).await.best().map(|v| v.score);
        }
        // One permit covers setup and both sites. A slow resolver must not
        // consume the HTTPS budget or run an unbounded background task.
        let g = &self.gateway;
        if !(0..probe::HOSTS.len()).any(|site| allowed(g, p, site)) {
            return None;
        }
        let _slot = self.slots.acquire().await.ok()?;
        g.with_probe_addresses(&self.setup, p, async {
            for site in 0..probe::HOSTS.len() {
                if allowed(g, p, site)
                    && let Some(t) = timed_request(g, p, site).await
                {
                    return Some(t.score);
                }
            }
            None
        })
        .await
        .ok()
        .flatten()
    }

    async fn read(&self, path: Path) -> Reading {
        let main = self.one(path, 0).await;
        let alternate = if main.is_none() {
            self.one(path, 1).await
        } else {
            None
        };
        Reading {
            path,
            main,
            alternate,
        }
    }

    async fn others(&self, paths: Vec<Path>) -> Vec<Reading> {
        stream::iter(paths)
            .map(|p| self.read(p))
            .buffer_unordered(FANOUT - 1)
            .collect()
            .await
    }

    // A successful primary remains the displayed health result. Only
    // obtain the missing secondary observations needed to compare peers.
    async fn align(&self, current: &mut Reading, peers: &mut [Reading]) {
        if current.main.is_some() {
            if peers
                .iter()
                .any(|row| row.main.is_none() && row.alternate.is_some())
            {
                current.alternate = self.one(current.path, 1).await;
            }
        } else if current.alternate.is_some() {
            stream::iter(peers.iter_mut().filter(|other| other.main.is_some()))
                .for_each_concurrent(FANOUT - 1, |row| async {
                    row.alternate = self.one(row.path, 1).await;
                })
                .await;
        }
    }

    pub async fn collect(
        &self,
        active: Path,
        paths: Vec<Path>,
        first: oneshot::Sender<Option<Sample>>,
    ) -> Scores {
        let initial = async {
            let value = self.read(active).await;
            let _ = first.send(value.best().map(|v| v.score));
            value
        };
        let (mut current, mut peers) = tokio::join!(initial, self.others(paths));
        let mut output = Scores {
            readings: vec![(active, current.best().map(|v| v.score))],
            pairs: Vec::with_capacity(peers.len()),
        };
        self.align(&mut current, &mut peers).await;
        let mut late = vec![];
        for row in peers {
            if current.needs_repeat(&row) {
                late.push(row.path)
            } else {
                output.push(current, row)
            }
        }
        // Keep each batch's fresh reference. Replacing the global reference
        // would retroactively compare early candidates against the wrong time.
        for chunk in late.chunks(FANOUT - 2) {
            let (mut reference, mut batch) =
                tokio::join!(self.read(active), self.others(chunk.to_vec()));
            self.align(&mut reference, &mut batch).await;
            for row in batch {
                output.push(reference, row)
            }
        }
        output
    }
}

async fn request(g: Arc<Gateway>, slots: Arc<Semaphore>, p: Path, site: usize) -> Option<Timed> {
    if !allowed(&g, p, site) {
        return None;
    }
    let _slot = slots.acquire().await.ok()?;
    timed_request(&g, p, site).await
}

fn allowed(g: &Gateway, p: Path, site: usize) -> bool {
    let Ok(target) = Target::new(probe::HOSTS[site], 443) else {
        return false;
    };
    match g.cfg.decide(&target) {
        Decision::Group => true,
        Decision::Fixed(i) => i == p.index,
        _ => false,
    }
}

async fn timed_request(g: &Gateway, p: Path, site: usize) -> Option<Timed> {
    let start = Instant::now();
    let result = timeout(TIMEOUT, probe::via(g, p, site, false)).await;
    let elapsed = start.elapsed();
    if probe::diagnostic_enabled() {
        let status = match &result {
            _ if elapsed >= TIMEOUT => "timeout",
            Ok(Ok(())) => "204",
            Err(_) => "timeout",
            Ok(Err(e)) => probe::failure_label(e),
        };
        eprintln!(
            "probe stage=https index={} ingress={} site={} result={} elapsed_ms={}",
            g.cfg.nodes[p.index].index,
            p.ingress(),
            site,
            status,
            elapsed.as_millis()
        );
    }

    if !matches!(result, Ok(Ok(()))) {
        return None;
    }
    Some(Timed {
        score: Sample::measured(site, elapsed)?,
        at: start + elapsed,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row(path: Path, start: Instant, x: Option<u64>, y: Option<u64>) -> Reading {
        let stamp = |site, ms| Timed {
            score: Sample::measured(site, Duration::from_millis(ms)).unwrap(),
            at: start,
        };
        Reading {
            path,
            main: x.map(|ms| stamp(0, ms)),
            alternate: y.map(|ms| stamp(1, ms)),
        }
    }

    fn pool() -> Config {
        let mut yaml = String::from("proxies:\n");
        for i in 0..12 {
            yaml.push_str(&format!(
                "  - {{name: s{i}, type: trojan, server: 127.0.0.1, port: 443, password: demo}}\n"
            ));
        }
        yaml.push_str("rules: [ 'MATCH,PROXY' ]");
        let mut cfg = Config::parse(yaml.as_bytes()).unwrap();
        use crate::config::Protocol;
        for (i, kind) in [
            (7, Protocol::Vless),
            (8, Protocol::Anytls),
            (9, Protocol::Vless),
            (10, Protocol::Hysteria2),
            (11, Protocol::Vmess),
        ] {
            cfg.nodes[i].kind = kind;
        }
        cfg
    }

    #[test]
    fn first_wave_diversifies_only_eligible_paths_in_the_current_ingress() {
        let cfg = pool();
        let mut paths: Vec<_> = (0..12).filter(|&i| i != 7).map(Path::plain).collect();
        paths.extend([Path::warp(10), Path::warp(0)]);
        startup_order(&cfg, &mut paths);
        let mut expected = [0, 8, 9, 10, 11, 1, 2, 3, 4, 5, 6]
            .map(Path::plain)
            .to_vec();
        expected.extend([Path::warp(10), Path::warp(0)]);
        assert_eq!(paths, expected);
        startup_order(&cfg, &mut paths);
        assert_eq!(paths, expected);
        let mut via: Vec<_> = (0..12).map(Path::warp).collect();
        startup_order(&cfg, &mut via);
        assert_eq!(&via[..FANOUT], &[0, 7, 8, 10, 11, 1].map(Path::warp));
        for mut small in [
            vec![],
            vec![Path::warp(2)],
            vec![Path::plain(4), Path::plain(5), Path::plain(11)],
        ] {
            let original = small.clone();
            startup_order(&cfg, &mut small);
            assert_eq!(small, original);
        }
    }

    #[test]
    fn cold_start_can_bootstrap_dns_without_borrowing_another_route() {
        let mut cfg = pool();
        for n in &mut cfg.nodes {
            n.addr = Target::new("shared.example.org", 443).unwrap();
        }
        cfg.nodes[5].addr = Target::new("192.0.2.5", 443).unwrap();
        cfg.nodes[6].addr = Target::new("2001:db8::6", 443).unwrap();
        let mut paths: Vec<_> = (0..12).filter(|&i| i != 5).map(Path::plain).collect();
        paths.push(Path::warp(5));
        startup_order(&cfg, &mut paths);
        assert_eq!(&paths[..FANOUT], &[0, 7, 8, 10, 11, 6].map(Path::plain));
        assert_eq!(&paths[FANOUT..11], &[1, 2, 3, 4, 9].map(Path::plain));
        assert_eq!(paths.last(), Some(&Path::warp(5)));
        paths.retain(|p| *p != Path::plain(6));
        let original = paths.clone();
        startup_order(&cfg, &mut paths);
        assert_eq!(paths, original);
        let mut single: Vec<_> = (0..7).map(Path::warp).collect();
        single.remove(5);
        single.push(Path::warp(5));
        let original = single.clone();
        startup_order(&cfg, &mut single);
        assert_eq!(single, original);
    }

    #[tokio::test]
    async fn startup_skips_disallowed_sites_before_taking_a_permit() {
        let cfg = Config::parse(
            br#"proxies:
  - {name: s, type: trojan, server: example.org, port: 443, password: demo}
rules: [ "DOMAIN,primary.test,DIRECT", "DOMAIN,secondary.test,REJECT", "MATCH,PROXY" ]"#,
        )
        .unwrap();
        let g = Gateway::new(cfg.into(), Arc::new(crate::protocol::Warp::new(None)));
        let probes = Probes::new(g.into(), None, Arc::new(Semaphore::new(0)));
        let result = timeout(Duration::from_millis(100), probes.measure(Path::plain(0))).await;
        assert!(matches!(result, Ok(None)));
    }

    #[test]
    fn auxiliary_reference_is_separate_and_must_be_close_enough() {
        let t = Instant::now();
        let a = row(Path::warp(0), t, Some(95), Some(220));
        let b = row(Path::plain(0), t + MAX_GAP, None, Some(160));
        assert_eq!(a.best().unwrap().score.site, 0);
        assert_eq!(
            a.comparison(&b).map(|(a, b)| (a.site, a.ms, b.ms)),
            Some((1, 220, 160))
        );
        assert!(!a.needs_repeat(&b));
        let late = row(
            b.path,
            t + MAX_GAP + Duration::from_nanos(1),
            None,
            Some(140),
        );
        assert!(a.needs_repeat(&late));
        assert!(a.comparison(&late).is_none());
        let unrelated = row(b.path, t, None, None);
        assert!(a.comparison(&unrelated).is_none());
        assert!(!a.needs_repeat(&unrelated));
    }
    #[test]
    fn repeated_batches_keep_distinct_reference_samples() {
        let mut scores = Scores {
            readings: vec![],
            pairs: vec![],
        };
        let t = Instant::now();
        for (n, ms) in [100, 500].into_iter().enumerate() {
            let at = t + Duration::from_secs(42 * n as u64);
            scores.push(
                row(Path::warp(0), at, Some(ms), None),
                row(Path::plain(n), at, Some(ms - 30), None),
            );
        }
        assert_eq!(
            scores
                .pairs
                .iter()
                .map(|x| (x.1.ms, x.2.ms))
                .collect::<Vec<_>>(),
            [(100, 70), (500, 470)]
        );
    }
}
