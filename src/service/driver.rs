//! A single writer owns the route policy. Measurements only return samples.
//! A selection is published after a separate, fresh request through the mixed
//! listener verifies the exact path. Ordinary clients keep the old snapshot.
use super::{
    App, Arc, Config, Context, Duration, Gateway, Mode, Path, Relaxed, Result, View, WarpMode,
    bail,
    control::{Command, Task},
    ensure, epoch, mpsc,
};
use crate::{error, target::route_source as network};
use crate::{
    inbound, probe,
    selection::{CHECK, FANOUT, Policy, SWEEP, Sample, TIMEOUT},
    warp::enroll,
};
use futures_util::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::IpAddr};
use tokio::time::{Instant, timeout};

#[derive(Serialize, Deserialize)]
struct Saved {
    node: String,
    warp: bool,
}

async fn measure(g: &Gateway, p: Path) -> Option<Sample> {
    for site in 0..probe::HOSTS.len() {
        let target = crate::target::Target::new(probe::HOSTS[site], 443).ok()?;
        match g.cfg.decide(&target) {
            super::Decision::Group => {}
            super::Decision::Fixed(i) if i == p.index => {}
            _ => continue,
        }
        let start = Instant::now();
        let result = timeout(TIMEOUT, probe::via(g, p, site, false)).await;
        let elapsed = start.elapsed();
        if probe::diagnostic_enabled() {
            let status = match &result {
                _ if elapsed >= TIMEOUT => "timeout",
                Ok(Ok(())) => "204",
                Err(_) => "timeout",
                Ok(Err(e)) => match e.to_string().as_str() {
                    "target TLS" => "target_tls",
                    "target expected HTTP 204" => "status_not_204",
                    "node TCP unavailable" => "tcp_unavailable",
                    "REALITY peer or handshake rejected" => "node_tls",
                    _ => "other_failure",
                },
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
        if matches!(result, Ok(Ok(())))
            && let Some(score) = Sample::measured(site, elapsed)
        {
            return Some(score);
        }
    }
    None
}

type Scores = Vec<(Path, Option<Sample>)>;
async fn score(g: &Gateway, paths: Vec<Path>, limit: usize) -> Scores {
    stream::iter(paths)
        .map(|p| async move { (p, measure(g, p).await) })
        .buffer_unordered(limit)
        .collect()
        .await
}
struct Round {
    handle: tokio::task::JoinHandle<Scores>,
    active: Option<Sample>,
    started: u64,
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
    origin: Instant,
    warp_pool: HashSet<usize>,
    source: Option<IpAddr>,
    ticket: u64,
    next_check: Instant,
    next_sweep: Instant,
    next_cleanup: Instant,
    round: Option<Round>,
}
impl Engine {
    fn seconds(&self) -> u64 {
        self.origin.elapsed().as_secs()
    }
    fn valid(&self) -> bool {
        self.source.is_some()
            && self.ticket == self.app.epoch.load(Relaxed)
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
        let now = self.seconds();
        let mut next = v.clone();
        next.active = Some(p);
        next.serial += 1;
        next.verified_at = Some(epoch());
        next.last_probe = Some(sample.ms);
        next.reason = reason;
        next.healthy = next.healthy.max(1);
        if p.warp {
            self.warp_pool.insert(p.index);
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
            *live = next;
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
        self.next_check = Instant::now() + Duration::from_secs(CHECK);
        if v.active.is_none() {
            self.next_sweep = Instant::now() + Duration::from_secs(1);
        }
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
        if fast {
            // A slow confirmation must not suspend the independent clocks of
            // the other probes. Keep its slot free until it finishes. Dropping
            // the set cancels any outstanding work on commit or invalidation.
            let mut jobs = tokio::task::JoinSet::new();
            let mut pending = paths.into_iter();
            loop {
                for p in pending.by_ref().take(FANOUT - jobs.len()) {
                    let gateway = v.gateway.clone();
                    jobs.spawn(async move { (p, measure(&gateway, p).await) });
                }
                let Some(result) = jobs.join_next().await else {
                    break;
                };
                if !self.valid() {
                    return false;
                }
                if let Ok((p, Some(s))) = result
                    && self.commit(v, p, s, reason).await
                {
                    return true;
                }
            }
        } else {
            for batch in paths.chunks(FANOUT) {
                let mut results = score(&v.gateway, batch.to_vec(), FANOUT).await;
                results.sort_by_key(|(p, m)| (m.map_or(u32::MAX, |s| s.ns), p.warp, p.index));
                for (p, m) in results {
                    if !self.valid() {
                        return false;
                    }
                    if let Some(s) = m {
                        if p.warp {
                            self.warp_pool.insert(p.index);
                        }
                        if self.commit(v, p, s, reason).await {
                            return true;
                        }
                    }
                }
            }
        }
        false
    }
    async fn choose(&mut self, v: &View, prefer: Option<Path>, reason: &'static str) -> bool {
        if let Some(p) = prefer.filter(|p| v.mode.allows(*p))
            && self.try_batch(v, vec![p], reason, true).await
        {
            return true;
        }
        for via in [false, true] {
            if via && !v.gateway.warp.ready().await {
                continue;
            }
            let paths = self
                .candidates(v, via)
                .into_iter()
                .filter(|p| Some(*p) != prefer)
                .collect();
            if self.try_batch(v, paths, reason, true).await {
                return true;
            }
            if !self.valid() {
                break;
            }
        }
        false
    }
    async fn failover(&mut self, v: &View, active: Path) {
        let mut batch: Vec<_> = self
            .candidates(v, false)
            .into_iter()
            .filter(|&p| p != active)
            .collect();
        let mut remaining = self.candidates(v, true);
        remaining.retain(|&p| p != active);
        if !active.warp && remaining.contains(&Path::warp(active.index)) {
            batch.insert(0, Path::warp(active.index));
            remaining.retain(|p| p.index != active.index);
            self.warp_pool.insert(active.index);
        }
        if self.try_batch(v, batch, "failure", false).await {
            return;
        }
        if self.try_batch(v, remaining, "failure", false).await {
            return;
        }
        if !self.valid() || self.app.recent(v.serial) {
            return;
        }
        let mut live = self.app.view.write().unwrap();
        live.active = None;
        live.serial += 1;
        live.reason = "all_failed";
        live.verified_at = None;
        live.healthy = 0;
        live.warp_candidates = 0;
        self.next_check = Instant::now() + Duration::from_secs(CHECK);
        self.policy = Policy::default();
    }
    async fn tick(&mut self) {
        let source = network();
        let t = Instant::now();
        if t >= self.next_cleanup {
            self.app.current().gateway.release_idle();
            self.next_cleanup = t + Duration::from_secs(CHECK);
        }
        if self.source != source {
            self.round = None;
            self.source = source;
            self.policy = Policy::default();
            self.warp_pool.clear();
            self.next_check = Instant::now();
            self.next_sweep = self.next_check;
            let mut live = self.app.view.write().unwrap();
            live.online = source.is_some();
            live.serial += 1;
            live.active = None;
            live.verified_at = None;
            live.healthy = 0;
            live.warp_candidates = 0;
            live.last_probe = None;
            live.reason = if live.online {
                "network_changed"
            } else {
                "offline"
            };
            live.gateway = Arc::new(Gateway::new(
                live.gateway.cfg.clone(),
                live.gateway.warp.clone(),
            ));
        }
        if self.source.is_none() {
            return;
        }
        let v = self.app.current();
        let now = self.seconds();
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
        if self
            .round
            .as_ref()
            .is_some_and(|job| job.handle.is_finished())
        {
            self.finish_round(active).await;
            return;
        }
        let start = Instant::now();
        let sweep = start >= self.next_sweep && self.round.is_none();
        let check = start >= self.next_check;
        if !sweep && !check {
            return;
        }
        if sweep {
            self.next_sweep = start + Duration::from_secs(SWEEP);
            let mut paths = self.candidates(&v, false);
            paths.extend(
                self.candidates(&v, true)
                    .into_iter()
                    .filter(|p| self.warp_pool.contains(&p.index)),
            );
            paths.retain(|p| *p != active);
            // Reserve one slot for the health timer even if the remaining
            // nodes take several minutes to complete. A round is immutable.
            let gateway = v.gateway.clone();
            let handle = tokio::spawn(async move { score(&gateway, paths, FANOUT - 1).await });
            self.round = Some(Round {
                handle,
                active: None,
                started: now,
                serial: v.serial,
                ticket: self.ticket,
            });
        }
        let sample = measure(&v.gateway, active).await;
        if !self.valid() {
            self.round = None;
            return;
        }
        self.app.view.write().unwrap().last_probe = sample.map(|x| x.ms);
        if sweep {
            self.round.as_mut().unwrap().active = sample;
        }
        if check {
            self.next_check = start + Duration::from_secs(CHECK);
            if self
                .policy
                .failed(now, sample.is_some(), false, self.app.recent(v.serial))
            {
                self.round = None;
                self.failover(&v, active).await;
                return;
            }
        }
        if self
            .round
            .as_ref()
            .is_some_and(|job| job.handle.is_finished())
        {
            self.finish_round(active).await;
        }
    }
    async fn finish_round(&mut self, active: Path) {
        let Some(mut job) = self.round.take() else {
            return;
        };
        let Ok(mut scores) = (&mut job.handle).await else {
            return;
        };
        if !self.valid() || job.ticket != self.ticket {
            return;
        }
        let mut v = self.app.current();
        if job.serial != v.serial || v.active != Some(active) {
            return;
        }
        scores.push((active, job.active));
        v.healthy = scores
            .iter()
            .filter(|(_, m)| m.is_some())
            .map(|(p, _)| p.index)
            .collect::<HashSet<_>>()
            .len();
        v.warp_candidates = scores.iter().filter(|(p, m)| p.warp && m.is_some()).count();
        {
            let mut current = self.app.view.write().unwrap();
            current.healthy = v.healthy;
            current.warp_candidates = v.warp_candidates;
        }
        if let Some(next) = self.policy.sweep(job.started, active, &scores) {
            let Some(m) = scores.iter().find(|(p, _)| *p == next).and_then(|s| s.1) else {
                return;
            };
            let reason = if active.warp && !next.warp && next.index == active.index {
                "return"
            } else {
                "faster"
            };
            self.commit(&v, next, m, reason).await;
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
                "manual"
            }
            Command::Reload => {
                let c = Config::read(&self.app.file)?;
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
                next.gateway = Arc::new(Gateway::new(Arc::new(c), next.gateway.warp.clone()));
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
            self.next_sweep = Instant::now() + Duration::from_secs(1);
        }
        Ok(())
    }
}

async fn background_warp(app: Arc<App>, consent: bool) {
    // The transport spans reloads, but the old gateway and its stream and
    // datagram pools belong only to the previous configuration generation.
    let warp = {
        let current = app.current();
        if current.gateway.cfg.warp == WarpMode::Off {
            return;
        }
        current.gateway.warp.clone()
    };
    let mut delay = 15;
    loop {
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
                    tokio::time::sleep(Duration::from_secs(delay)).await;
                    delay = (delay * 2).min(900);
                    continue;
                }
            }
        }
        app.view.write().unwrap().warp_status = "identity_ready";
        let retry = match warp.tunnel().await {
            Ok(s) => {
                app.view.write().unwrap().warp_status = "tunnel_ready";
                delay = 15;
                let mut misses = 0;
                while s.alive() {
                    tokio::select! {_ = tokio::time::sleep(Duration::from_secs(30))=>{},_ = s.closed()=>break}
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
        app.view.write().unwrap().warp_status = retry;
        tokio::time::sleep(Duration::from_secs(delay)).await;
        delay = (delay * 2).min(300);
    }
}

pub async fn run(app: Arc<App>, mut tasks: mpsc::Receiver<Task>, consent: bool) {
    let warp = tokio::spawn(background_warp(app.clone(), consent));
    let source = network();
    app.view.write().unwrap().online = source.is_some();
    let mut engine = Engine {
        app: app.clone(),
        policy: Policy::default(),
        origin: Instant::now(),
        ticket: 1,
        source,
        round: None,
        warp_pool: HashSet::new(),
        next_check: Instant::now(),
        next_sweep: Instant::now(),
        next_cleanup: Instant::now() + Duration::from_secs(CHECK),
    };
    let mut timer = tokio::time::interval(Duration::from_millis(250));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let task = tokio::select! {
            biased;
            task=tasks.recv()=>task,
            _=timer.tick()=>{
                engine.ticket=app.epoch.load(Relaxed);
                tokio::select!{biased; task=tasks.recv()=>task,_=engine.tick()=>continue}
            }
        };
        let Some(task) = task else { break };
        engine.ticket = task.epoch;
        let _ = task.reply.send(
            engine
                .change(task.command)
                .await
                .map_err(error::or(error::INVALID)),
        );
    }
    warp.abort()
}
