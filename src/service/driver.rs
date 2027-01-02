//! A single writer owns the route policy. Measurements only return samples.
//! A selection is published after a separate, fresh request through the mixed
//! listener verifies the exact path. Ordinary clients keep the old snapshot.
use super::measure::{Probes, Scores, startup_order};
use super::{
    App, Arc, Config, Context, Duration, Mode, Path, Relaxed, Result, View, WarpMode, bail,
    control::{Command, Task},
    ensure, epoch, mpsc,
};
use crate::{
    error,
    target::{Sources, route_source as network},
};
use crate::{
    inbound, probe,
    selection::{CHECK, FANOUT, Policy, SWEEP, Sample, TIMEOUT},
    warp::enroll,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    time::SystemTime,
};
use tokio::sync::{Semaphore, oneshot};
use tokio::time::{Instant, timeout};

#[derive(Serialize, Deserialize)]
struct Saved {
    node: String,
    warp: bool,
}

fn ranked_key(p: Path, s: Sample) -> (usize, u32, bool, usize) {
    (s.site, s.ns, p.warp, p.index)
}

// On systems where the monotonic clock pauses during sleep a long-lived
// probe can otherwise vote after a resume. A large wall-clock correction
// is handled conservatively in exactly the same way.
fn clock_changed(elapsed: Duration, wall: Option<Duration>) -> bool {
    wall.is_none_or(|w| elapsed.abs_diff(w) >= Duration::from_secs(CHECK))
}

// Independent timers drift a little on every wake. Delay the earlier job
// instead of probing twice or counting a check before its full interval.
fn deadlines(check: Instant, ranking: Instant) -> (Instant, Instant) {
    let later = check.max(ranking);
    if later - check.min(ranking) <= Duration::from_secs(1) {
        (later, later)
    } else {
        (check, ranking)
    }
}

struct Round {
    handle: tokio::task::JoinHandle<Scores>,
    result: Option<Result<Scores, tokio::task::JoinError>>,
    probes: Arc<Probes>,
    started: Duration,
    serial: u64,
    ticket: u64,
}
impl Drop for Round {
    fn drop(&mut self) {
        self.handle.abort()
    }
}
struct Engine {
    app: Arc<App>,
    policy: Policy,
    failure_activity: Option<u64>,
    origin: Instant,
    warp_pool: HashSet<usize>,
    last_scores: HashMap<Path, Sample>,
    slots: Arc<Semaphore>,
    source: Option<Sources>,
    clock: (Instant, SystemTime),
    ticket: u64,
    next_check: Instant,
    next_sweep: Instant,
    next_cleanup: Instant,
    round: Option<Round>,
}
impl Engine {
    fn probes(&self, v: &View) -> Arc<Probes> {
        Probes::new(v.gateway.clone(), v.active, self.slots.clone())
    }
    fn due(&self) -> (Instant, Instant) {
        if self.round.is_none() {
            deadlines(self.next_check, self.next_sweep)
        } else {
            (self.next_check, self.next_sweep)
        }
    }
    fn clock_changed(&self) -> bool {
        clock_changed(self.clock.0.elapsed(), self.clock.1.elapsed().ok())
    }
    fn valid(&self) -> bool {
        self.source.is_some()
            && self.ticket == self.app.epoch.load(Relaxed)
            && !self.clock_changed()
            && self.source == network()
    }
    fn candidates(&self, v: &View, via: bool) -> Vec<Path> {
        if via && v.gateway.cfg.warp == WarpMode::Off
            || !via && v.gateway.cfg.warp == WarpMode::Required
        {
            return vec![];
        }
        v.gateway
            .cfg
            .members
            .iter()
            .map(|&index| {
                if via {
                    Path::warp(index)
                } else {
                    Path::plain(index)
                }
            })
            .filter(|p| v.mode.allows(*p))
            .collect()
    }
    async fn commit(&mut self, v: &View, p: Path, sample: Sample, reason: &'static str) -> bool {
        if !self.valid() || !v.mode.allows(p) {
            return false;
        }
        let Ok(_slot) = self.slots.clone().acquire_owned().await else {
            return false;
        };
        let t = Instant::now();
        let result = timeout(
            TIMEOUT,
            inbound::verify(&self.app, v.gateway.clone(), p, sample.site),
        )
        .await;
        if !matches!(result, Ok(Ok(()))) || t.elapsed() >= TIMEOUT || !self.valid() {
            if probe::diagnostic_enabled() {
                eprintln!(
                    "probe stage=verify index={} ingress={} failed elapsed_ms={}",
                    v.gateway.cfg.nodes[p.index].index,
                    p.ingress(),
                    t.elapsed().as_millis()
                );
            }
            return false;
        }
        let now = self.origin.elapsed();
        let mut next = v.clone();
        next.active = Some(p);
        next.serial += 1;
        next.verified_at = Some(epoch());
        next.last_probe = Some(sample.ms);
        next.reason = reason;
        next.healthy = next.healthy.max(1);
        if p.warp {
            next.warp_candidates = next.warp_candidates.max(1);
        }
        let saved = Saved {
            node: next.name(p).to_owned(),
            warp: p.warp,
        };
        {
            let mut live = self.app.view.write().unwrap();
            if self.ticket != self.app.epoch.load(Relaxed) {
                return false;
            }
            next.warp_status = live.warp_status;
            next.captured = live.captured;
            next.gateway.dns.set_active(next.active);
            *live = next;
        }
        if p.warp {
            self.warp_pool.insert(p.index);
        }
        if self.app.state.save("last-path.json", &saved).is_err() {
            eprintln!("could not persist last verified path");
        }
        eprintln!(
            "route verified index={} ingress={} reason={} elapsed_ms={}",
            v.gateway.cfg.nodes[p.index].index,
            p.ingress(),
            reason,
            t.elapsed().as_millis()
        );
        self.round = None;
        self.policy.committed(now);
        self.failure_activity = None;
        let now = Instant::now();
        if v.active.is_none() || matches!(reason, "reload" | "manual") {
            self.next_sweep = now + Duration::from_secs(1);
        }
        self.next_check = self.next_sweep.min(now + Duration::from_secs(CHECK));
        true
    }
    async fn try_batch(
        &mut self,
        v: &View,
        paths: Vec<Path>,
        reason: &'static str,
        fast: bool,
    ) -> bool {
        if paths.is_empty() {
            return false;
        }
        let probes = self.probes(v);
        // A completed primary does not need to wait for a silent peer's
        // two deadlines. Preserve primary preference for a recovery cohort.
        // Other probes keep running while the listener verifies a candidate.
        let width = if fast { paths.len() } else { FANOUT };
        for cohort in paths.chunks(width) {
            // A large subscription can take minutes to exhaust. An already
            // recovered active path must not wait behind every dead peer.
            if !fast && self.retry_active(v).await {
                return true;
            }
            let mut incoming = cohort.iter().copied();
            let mut jobs = tokio::task::JoinSet::new();
            let mut ready = Vec::new();
            loop {
                if !self.valid() {
                    return false;
                }
                if ready.is_empty() {
                    for p in incoming.by_ref().take(FANOUT - jobs.len()) {
                        let probes = probes.clone();
                        let plain = Path::plain(p.index);
                        let missed = if v.active.is_none()
                            && p.warp
                            && v.gateway.cfg.warp == WarpMode::Auto
                            && v.mode.allows(plain)
                        {
                            v.gateway.dns.deferred(&v.gateway.cfg.nodes[p.index])
                        } else {
                            None
                        };
                        jobs.spawn(async move {
                            let result = probes.measure(p).await;
                            // A late tunnel can resolve the node even when
                            // its WARP ingress fails. Give the ordinary path
                            // one immediate probe on the new answer.
                            if result.is_none() && missed.is_some_and(|m| m.resolved()) {
                                (plain, probes.measure(plain).await)
                            } else {
                                (p, result)
                            }
                        });
                    }
                }
                if !ready.is_empty() {
                    ready.sort_unstable_by_key(|&(p, s)| ranked_key(p, s));
                    let (p, s) = ready[0];
                    if fast || s.site == 0 || jobs.is_empty() {
                        ready.swap_remove(0);
                        if self.commit(v, p, s, reason).await {
                            return true;
                        }
                        continue;
                    }
                }
                let Some(mut outcome) = jobs.join_next().await else {
                    break;
                };
                loop {
                    if let Ok((p, Some(s))) = outcome {
                        ready.push((p, s));
                    }
                    let Some(more) = jobs.try_join_next() else {
                        break;
                    };
                    outcome = more;
                }
            }
        }
        false
    }

    async fn retry_active(&mut self, v: &View) -> bool {
        let Some(active) = v.active else { return false };
        let now = Instant::now();
        if now < self.next_check || !self.valid() {
            return false;
        }
        self.next_check = now + Duration::from_secs(CHECK);
        if let Some(sample) = self.probes(v).measure(active).await {
            return self.commit(v, active, sample, "recovery").await;
        }
        false
    }

    async fn choose(&mut self, v: &View, prefer: Option<Path>, reason: &'static str) -> bool {
        let prefer = prefer.filter(|p| {
            v.mode.allows(*p)
                && if p.warp {
                    v.gateway.cfg.warp != WarpMode::Off
                } else {
                    v.gateway.cfg.warp != WarpMode::Required
                }
        });
        if let Some(p) = prefer
            && self.try_batch(v, vec![p], reason, true).await
        {
            return true;
        }
        for via in [false, true] {
            if via && !v.gateway.warp.ready().await {
                continue;
            }
            let mut paths: Vec<_> = self
                .candidates(v, via)
                .into_iter()
                .filter(|p| Some(*p) != prefer)
                .collect();
            if v.active.is_none() {
                startup_order(&v.gateway.cfg, &mut paths);
            }
            if self.try_batch(v, paths, reason, true).await {
                return true;
            }
            if !self.valid() {
                break;
            }
        }
        false
    }

    async fn failover(&mut self, v: &View, active: Path, since: u64) {
        let mate = Path {
            index: active.index,
            warp: !active.warp,
        };
        if v.gateway.cfg.warp != WarpMode::Off {
            self.warp_pool.insert(active.index);
        }
        let mut batch = self.candidates(v, false);
        let mut remaining = vec![];
        if v.gateway.warp.ready().await {
            let (known, extra): (Vec<_>, Vec<_>) = self
                .candidates(v, true)
                .into_iter()
                .partition(|p| self.warp_pool.contains(&p.index));
            batch.extend(known);
            remaining = extra;
        }
        batch.retain(|p| *p != active);
        let prior = &self.last_scores;
        batch.sort_by_key(|p| {
            let last = prior.get(p).map(|s| ranked_key(*p, *s));
            (*p != mate, last.is_none(), last, p.warp, p.index)
        });
        if self.try_batch(v, batch, "failure", false).await {
            return;
        }
        // A previously unused WARP route becomes eligible for future
        // comparisons as soon as we actually try its batch.
        for chunk in remaining.chunks(FANOUT) {
            self.warp_pool.extend(chunk.iter().map(|p| p.index));
            if self.try_batch(v, chunk.to_vec(), "failure", false).await {
                return;
            }
            if !self.valid() {
                return;
            }
        }
        if !self.valid() || self.app.recent(v.serial, since) {
            return;
        }
        // If a large search took a health interval, recheck the active
        // route before publishing REJECT. A transient fault may have cleared.
        if self.retry_active(v).await {
            return;
        }
        if !self.valid() || self.app.recent(v.serial, since) {
            return;
        }
        let mut live = self.app.view.write().unwrap();
        if live.serial != v.serial || self.ticket != self.app.epoch.load(Relaxed) {
            return;
        }
        live.active = None;
        live.gateway.dns.set_active(None);
        live.serial += 1;
        live.reason = "all_failed";
        live.verified_at = None;
        live.last_probe = None;
        live.healthy = 0;
        live.warp_candidates = 0;
        self.next_check = Instant::now() + Duration::from_secs(CHECK);
        self.policy = Policy::default();
        self.failure_activity = None;
        self.last_scores.clear();
    }
    async fn wake(&mut self) {
        // Sleep until actual work or the next route check. The join handle
        // wakes us as soon as a ranking pass completes.
        let mut deadline = Instant::now() + Duration::from_secs(1);
        if self.source.is_some() {
            let (check, ranking) = self.due();
            if self.round.is_none() && self.app.current().active.is_some() {
                deadline = deadline.min(check.min(ranking));
            } else {
                deadline = deadline.min(self.next_check);
            }
        }
        let wait = tokio::time::sleep_until(deadline.min(self.next_cleanup));
        if let Some(job) = &mut self.round {
            if job.result.is_some() {
                return;
            }
            tokio::select! {
                result=&mut job.handle=>job.result=Some(result),
                _=wait=>{}
            }
        } else {
            wait.await
        }
    }

    async fn tick(&mut self) {
        let source = network();
        let t = Instant::now();
        if t >= self.next_cleanup {
            self.app.current().gateway.release_idle();
            self.next_cleanup = t + Duration::from_secs(CHECK);
        }
        let reset = self.source != source || self.clock_changed();
        self.clock = (t, SystemTime::now());
        if reset {
            self.round = None;
            self.source = source;
            self.policy = Policy::default();
            self.failure_activity = None;
            self.warp_pool.clear();
            self.last_scores.clear();
            self.next_check = Instant::now();
            self.next_sweep = self.next_check;
            let mut live = self.app.view.write().unwrap();
            live.online = source.is_some();
            live.serial += 1;
            live.active = None;
            live.gateway.dns.set_active(None);
            live.verified_at = None;
            live.healthy = 0;
            live.warp_candidates = 0;
            live.last_probe = None;
            live.reason = if live.online {
                "network_changed"
            } else {
                "offline"
            };
            if live.gateway.cfg.warp != WarpMode::Off {
                live.gateway.warp.reset_network();
                if matches!(
                    live.warp_status,
                    "tunnel_ready" | "tunnel_retry" | "data_retry"
                ) {
                    live.warp_status = "identity_ready";
                }
            }
            live.gateway = live.fresh_gateway(live.gateway.cfg.clone());
        }
        if self.source.is_none() {
            return;
        }
        let v = self.app.current();
        let Some(active) = v.active else {
            if Instant::now() < self.next_check {
                return;
            }
            let prefer = if matches!(v.reason, "starting" | "network_changed") {
                self.app
                    .state
                    .load::<Saved>("last-path.json")
                    .ok()
                    .flatten()
                    .and_then(|s| {
                        v.gateway
                            .cfg
                            .members
                            .iter()
                            .find(|&&idx| v.gateway.cfg.nodes[idx].name == s.node)
                            .map(|i| Path {
                                index: *i,
                                warp: s.warp,
                            })
                    })
            } else {
                None
            };
            let why = match v.reason {
                "starting" => "startup",
                "network_changed" => "network_changed",
                _ => "recovery",
            };
            if !self.choose(&v, prefer, why).await && self.valid() {
                self.next_check = Instant::now() + Duration::from_secs(5);
                self.app.view.write().unwrap().reason = "all_failed";
            }
            return;
        };
        let start = Instant::now();
        let now = start.duration_since(self.origin);
        let (health, ranking) = self.due();
        let sweep = start >= ranking && self.round.is_none();
        let check = start >= health;
        if sweep || check {
            let sample = if sweep {
                self.next_sweep = start + Duration::from_secs(SWEEP);
                let mut paths = self.candidates(&v, false);
                if v.gateway.warp.ready().await {
                    paths.extend(
                        self.candidates(&v, true)
                            .into_iter()
                            .filter(|p| self.warp_pool.contains(&p.index)),
                    );
                }
                paths.retain(|p| *p != active);
                // A high-index ordinary mate must not sit behind dozens
                // of slow nodes when the active route is WARP.
                if let Some(pos) = paths.iter().position(|p| p.index == active.index) {
                    paths[..=pos].rotate_right(1);
                }
                let probes = self.probes(&v);
                let worker = probes.clone();
                let (tx, rx) = oneshot::channel();
                let handle = tokio::spawn(async move { worker.collect(active, paths, tx).await });
                self.round = Some(Round {
                    handle,
                    probes,
                    started: now,
                    serial: v.serial,
                    ticket: self.ticket,
                    result: None,
                });
                let Ok(active_score) = rx.await else {
                    self.round = None;
                    return;
                };
                active_score
            } else {
                let probes = self
                    .round
                    .as_ref()
                    .map(|r| r.probes.clone())
                    .unwrap_or_else(|| self.probes(&v));
                probes.measure(active).await
            };
            if !self.valid() {
                self.round = None;
                return;
            }
            self.app.view.write().unwrap().last_probe = sample.map(|s| s.ms);
            if check {
                self.next_check = start + Duration::from_secs(CHECK);
                let confirmed = self.policy.failed(now, sample.is_some());
                if sample.is_some() {
                    self.failure_activity = None;
                } else {
                    // Evidence must advance between the two failed checks.
                    // A response before the outage cannot grant another
                    // whole health interval to a dead path.
                    let events = self.app.business_events();
                    let since = self.failure_activity.replace(events).unwrap_or(events);
                    if confirmed && !self.app.recent(v.serial, since) {
                        self.round = None;
                        self.failover(&v, active, since).await;
                        return;
                    }
                }
                if sample.is_none() && !sweep {
                    // A late result collected before this failure cannot
                    // restore a broken run of speed votes.
                    self.round = None;
                }
            }
        }
        if self.round.as_ref().is_some_and(|job| job.result.is_some()) {
            self.finish_round(active).await;
        }
    }

    async fn finish_round(&mut self, active: Path) {
        let Some(mut job) = self.round.take() else {
            return;
        };
        let Some(Ok(scores)) = job.result.take() else {
            return;
        };
        if !self.valid() || job.ticket != self.ticket {
            return;
        }
        let mut v = self.app.current();
        if job.serial != v.serial || v.active != Some(active) {
            return;
        }
        self.last_scores.clear();
        self.last_scores
            .extend(scores.readings.iter().filter_map(|&(p, s)| Some((p, s?))));
        v.healthy = self
            .last_scores
            .keys()
            .map(|p| p.index)
            .collect::<HashSet<_>>()
            .len();
        v.warp_candidates = self.last_scores.keys().filter(|p| p.warp).count();
        {
            let mut live = self.app.view.write().unwrap();
            live.healthy = v.healthy;
            live.warp_candidates = v.warp_candidates;
        }
        if let Some((next, measurement)) = self.policy.vote(job.started, active, scores.pairs) {
            let reason = if active.warp && !next.warp && next.index == active.index {
                "return"
            } else {
                "faster"
            };
            // The old snapshot remains selected throughout validation. If
            // confirmation fails, recheck it without waiting for the timer.
            if !self.commit(&v, next, measurement, reason).await && self.valid() {
                self.next_check = Instant::now();
            }
        }
    }

    async fn change(&mut self, command: Command) -> Result<()> {
        if self.round.take().is_some() {
            self.next_sweep = Instant::now() + Duration::from_secs(1);
        }
        let mut next = self.app.current();
        let reason = match command {
            Command::Use { node, warp } => {
                next.mode = if node == "auto" {
                    ensure!(!warp, "--warp requires a node");
                    Mode::Auto
                } else {
                    let i = next
                        .gateway
                        .cfg
                        .members
                        .iter()
                        .copied()
                        .find(|&idx| next.gateway.cfg.nodes[idx].name == node)
                        .context("unknown or disabled node")?;
                    if warp {
                        ensure!(next.gateway.cfg.warp != WarpMode::Off, "WARP disabled");
                        Mode::Warp(i)
                    } else {
                        Mode::Node(i)
                    }
                };
                next.healthy = 0;
                next.warp_candidates = 0;
                "manual"
            }
            Command::Reload => {
                let c = Config::read(&self.app.file)?;
                next.overwrite =
                    Arc::new(super::Overwrite::read(self.app.overwrite_file.as_deref())?);
                let old = &next.gateway.cfg;
                ensure!(
                    c.port == old.port && c.capture == old.capture && c.warp == old.warp,
                    "restart required for listener, capture or WARP policy changes"
                );
                let remap = |i: usize| {
                    c.members
                        .iter()
                        .copied()
                        .find(|&x| c.nodes[x].name == old.nodes[i].name)
                        .context("reload would remove the active node")
                };
                next.mode = match next.mode {
                    Mode::Node(i) => Mode::Node(remap(i)?),
                    Mode::Warp(i) => Mode::Warp(remap(i)?),
                    Mode::Auto => Mode::Auto,
                };
                if let Some(old) = next.active {
                    next.active = Some(Path {
                        index: remap(old.index)?,
                        warp: old.warp,
                    })
                }
                next.gateway = next.fresh_gateway(Arc::new(c));
                next.generation += 1;
                next.healthy = 0;
                next.warp_candidates = 0;
                "reload"
            }
            _ => bail!("invalid operation"),
        };
        let prefer = if reason == "reload" || next.mode == Mode::Auto {
            next.active
        } else {
            None
        };
        // Reload must revalidate the existing route against the new document.
        // A healthy neighbour would otherwise hide broken active credentials
        // and commit an unintended exit just because auto mode was enabled.
        let verified = match (reason, next.active) {
            ("reload", Some(path)) => self.try_batch(&next, vec![path], reason, true).await,
            _ => self.choose(&next, prefer, reason).await,
        };
        if !verified {
            return Err(error::message(
                error::UNAVAILABLE,
                "no verified path, previous selection preserved",
            ));
        }
        if reason == "reload" {
            next.gateway.cfg.report_skipped();
            self.warp_pool.clear();
            self.last_scores.clear();
            if let Some(p) = self.app.current().active.filter(|p| p.warp) {
                self.warp_pool.insert(p.index);
            }
            self.next_sweep = Instant::now() + Duration::from_secs(1);
        }
        Ok(())
    }
}

pub(super) async fn background_warp(app: Arc<App>, consent: bool) {
    // The transport spans reloads, but the old gateway and its stream and
    // datagram pools belong only to the previous configuration generation.
    let warp = {
        let current = app.current();
        if current.gateway.cfg.warp == WarpMode::Off {
            return;
        }
        current.gateway.warp.clone()
    };
    let mut changes = warp.watch_network();
    let mut enrollment_delay = 15;
    let mut delay = 2;
    'manager: loop {
        if !warp.ready().await {
            // A first POST cannot succeed without a route. Do not write a
            // registration intent that would need manual reconciliation.
            if consent && network().is_none() {
                app.view.write().unwrap().warp_status = "waiting_network";
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
            app.view.write().unwrap().warp_status = "enrolling";
            match enroll::prepare(&app.state, consent).await {
                Ok(d) => warp.set(d).await,
                Err(e) => {
                    let msg = e.to_string();
                    let (status, retry) = if msg.contains("requires explicit") {
                        eprintln!(
                            "WARP needs consent. Review {} and run 'atomhop warp init' under this account.",
                            enroll::TERMS
                        );
                        ("needs_consent", false)
                    } else if msg.contains("outcome unknown")
                        || msg.contains("corrupt")
                        || msg.contains("rejected")
                        || msg.contains("invalid WARP")
                        || msg.contains("insecure private")
                    {
                        ("attention", false)
                    } else {
                        ("enrollment_retry", true)
                    };
                    app.view.write().unwrap().warp_status = status;
                    if status == "needs_consent" {
                        // The owner can enroll with a second invocation while
                        // ordinary traffic continues. Poll local state only.
                        loop {
                            tokio::time::sleep(Duration::from_secs(3)).await;
                            match enroll::load(&app.state) {
                                Ok(Some(device)) => {
                                    warp.set(device).await;
                                    break;
                                }
                                Ok(None) => {}
                                Err(_) => {
                                    app.view.write().unwrap().warp_status = "attention";
                                    return;
                                }
                            }
                        }
                        continue;
                    }
                    if !retry {
                        return;
                    }
                    tokio::time::sleep(Duration::from_secs(enrollment_delay)).await;
                    enrollment_delay = (enrollment_delay * 2).min(900);
                    continue;
                }
            }
        }
        changes.borrow_and_update();
        app.view.write().unwrap().warp_status = "identity_ready";
        if network().is_none() {
            tokio::select! { _=changes.changed()=>{}, _=tokio::time::sleep(Duration::from_secs(2))=>{} }
            continue;
        }
        let retry = match warp.tunnel().await {
            Ok(s) => {
                app.view.write().unwrap().warp_status = "tunnel_ready";
                delay = 2;
                let mut misses = 0;
                while s.alive() {
                    tokio::select! {
                        _ = changes.changed() => continue 'manager,
                        _ = tokio::time::sleep(Duration::from_secs(30))=>{},
                        _ = s.closed()=>break
                    }
                    if s.check().await {
                        misses = 0;
                    } else {
                        misses += 1;
                    }
                    if misses == 2 {
                        break;
                    }
                }
                warp.discard(&s).await;
                "data_retry"
            }
            Err(e) if e.to_string().contains("data path") => "data_retry",
            Err(_) => "tunnel_retry",
        };
        if changes.has_changed().unwrap_or(false) {
            delay = 2;
            continue;
        }
        app.view.write().unwrap().warp_status = retry;
        tokio::select! {
            _ = changes.changed() => delay = 2,
            _ = tokio::time::sleep(Duration::from_secs(delay)) => delay = (delay * 2).min(300),
        }
    }
}

pub async fn run(app: Arc<App>, mut tasks: mpsc::Receiver<Task>, consent: bool) {
    let warp = tokio::spawn(background_warp(app.clone(), consent));
    let source = network();
    app.view.write().unwrap().online = source.is_some();
    let mut engine = Engine {
        app: app.clone(),
        policy: Policy::default(),
        failure_activity: None,
        origin: Instant::now(),
        clock: (Instant::now(), SystemTime::now()),
        ticket: 1,
        source,
        round: None,
        warp_pool: HashSet::new(),
        last_scores: HashMap::new(),
        slots: Arc::new(Semaphore::new(FANOUT)),
        next_check: Instant::now(),
        next_sweep: Instant::now(),
        next_cleanup: Instant::now() + Duration::from_secs(CHECK),
    };
    loop {
        let task = tokio::select! {
            biased;
            task=tasks.recv()=>task,
            _=engine.wake()=>{
                engine.ticket=app.epoch.load(Relaxed);
                tokio::select!{biased; task=tasks.recv()=>task,_=engine.tick()=>continue}
            }
        };
        let Some(mut task) = task else { break };
        loop {
            engine.ticket = task.epoch;
            tokio::select! {
                biased;
                incoming = tasks.recv() => {
                    // Drop the older validation and its probes immediately.
                    // Publication still checks the epoch under the view lock.
                    let _ = task.reply.send(Err(error::message(
                        error::UNAVAILABLE, "selection superseded by newer command")));
                    let Some(next) = incoming else { break };
                    task = next;
                }
                result = engine.change(task.command) => {
                    let _ = task.reply.send(result.map_err(error::or(error::INVALID)));
                    break;
                }
            }
        }
    }
    warp.abort()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn near_deadlines_coalesce_without_early_checks() {
        let now = Instant::now();
        let near = now + Duration::from_millis(130);
        assert_eq!(deadlines(now, near), (near, near));
        assert_eq!(deadlines(near, now), (near, near));
        let later = now + Duration::from_secs(8);
        assert_eq!(deadlines(now, later), (now, later));
        assert_eq!(deadlines(later, now), (later, now));
    }
    #[test]
    fn suspension_or_clock_correction_expires_measurements() {
        let one = Duration::from_secs(1);
        assert!(!clock_changed(one, Some(one)));
        assert!(clock_changed(one, Some(Duration::from_secs(16))));
        assert!(clock_changed(one, None));
        assert!(!clock_changed(one * 33, Some(one * 33)));
    }
}
