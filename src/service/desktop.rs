//! One listener per discovered owner, one scheduler and one provider lease.
//! Only newly accepted connections consult the current membership.
use super::*;
use crate::{
    selection::{CHECK, FANOUT, Policy, Sample, TIMEOUT},
    target::{Sources, route_source},
    workspace::{
        Library, SYSTEM,
        coverage::{self, Live},
    },
};
use futures_util::{StreamExt, future::join_all, stream};
use std::collections::{BTreeMap, HashSet};
use tokio::{
    sync::{OnceCell, Semaphore},
    task::JoinHandle,
    time::{Instant, timeout},
};

type Owners = BTreeMap<String, Vec<String>>;
type Apps = BTreeMap<String, Arc<App>>;
type History = Arc<Mutex<HashMap<Path, (u64, Option<Sample>)>>>;
type Cell = Arc<OnceCell<Option<Sample>>>;

const OVERWRITE: &str = "overwrite.json";

pub struct Desktop {
    prefix: Arc<Overwrite>,
    yaml: String,
    state: State,
    _guard: std::fs::File,
    library: Library,
    rules: Live,
    session: Option<Running>,
    updates: bool,
    authorized: bool,
}
impl Desktop {
    pub fn open(state: State, resources: &std::path::Path, updates: bool) -> Result<Self> {
        let guard = state.lock("instance.lock").context("Workspace in use")?;
        let yaml = state
            .load_limit::<String>(OVERWRITE, 1024 * 1024)?
            .unwrap_or_default();
        let prefix = Arc::new(Overwrite::parse(yaml.as_bytes())?);
        let mut library = Library::open(&state)?;
        let authorized = state.load::<bool>("access-v1.json")? == Some(true);
        library.warp = authorized;
        let rules = coverage::Policy::open(&state, resources)?;
        if authorized && updates {
            tokio::spawn(coverage::Policy::updates(state.clone(), rules.clone()));
        }
        Ok(Self {
            prefix,
            yaml,
            state,
            _guard: guard,
            library,
            rules,
            session: None,
            authorized,
            updates: updates && !authorized,
        })
    }
    pub async fn stop(&mut self) -> Result<()> {
        if let Some(s) = self.session.take() {
            s.stop().await?
        }
        Ok(())
    }
    pub async fn command(&mut self, cmd: Value, data: &[u8]) -> Result<Value> {
        let mut report = Value::Null;
        let mut warning = None;
        if self
            .session
            .as_ref()
            .is_some_and(|s| s.provider.is_finished() || s.scheduler.is_finished())
        {
            let trial = self
                .session
                .as_ref()
                .is_some_and(|s| s.trial && s.provider.is_finished());
            let clean = self.stop().await.is_ok();
            if !trial || !clean {
                warning = Some("Capture stopped. Check ProxyBridge and DNS before restarting.");
            }
        }
        let op = cmd["op"].as_str().context("Missing action")?;
        if !self.authorized && op != "authorize" {
            ensure!(op == "read", "Authorization required");
            return Ok(json!({"authorized":false,"running":false,"routes":{}}));
        }
        match op {
            "authorize" => {
                ensure!(
                    self.session.is_none() && cmd["consent"] == true,
                    "Authorization required"
                );
                self.state.save("access-v1.json", &false)?;
                self.authorized = false;
                crate::capture::Controller::authorize().await?;
                self.state.save("access-v1.json", &true)?;
                self.library.warp = true;
                if self.updates {
                    tokio::spawn(coverage::Policy::updates(
                        self.state.clone(),
                        self.rules.clone(),
                    ));
                    self.updates = false;
                }
                self.authorized = true;
            }
            "read" | "status" | "health" => {}
            "overwrite" | "checkOverwrite" => {
                let prefix = Arc::new(Overwrite::parse(data)?);
                if op == "checkOverwrite" {
                    return Ok(
                        json!({"authorized":true,"running":self.session.is_some(),"routes":{},"ignored":prefix.ignored,"ruleCount":prefix.len(),"dnsCount":prefix.dns_len()}),
                    );
                }
                let yaml = String::from_utf8(data.to_owned())?;
                self.state.save(OVERWRITE, &yaml)?;
                if let Some(session) = &self.session {
                    session.install(prefix.clone())
                }
                self.yaml = yaml;
                self.prefix = prefix;
            }
            "start" => {
                ensure!(self.session.is_none(), "Already running");
                ensure!(
                    self.library.empty().is_empty(),
                    "Add a server to every empty route"
                );
                let owners: Owners = serde_json::from_value(cmd["owners"].clone())?;
                let trial: Option<u16> = serde_json::from_value(cmd["trial"].clone())?;
                self.session = Some(
                    Running::start(
                        &self.state,
                        &self.library,
                        self.rules.clone(),
                        self.prefix.clone(),
                        owners,
                        trial,
                    )
                    .await?,
                );
            }
            "stop" => self.stop().await?,
            _ => {
                let mut next = self.library.clone();
                report = next.edit(&cmd, data).await?;
                if let Some(s) = &self.session {
                    ensure!(
                        next.groups().keys().all(|id| s.apps.contains_key(id)),
                        "Restart to include this application"
                    );
                }
                let nodes = next.nodes()?;
                next.save(&self.state)?;
                if let Some(s) = &self.session {
                    s.apply(&next, &nodes)
                }
                self.library = next;
            }
        }
        let mut result = if matches!(op, "status" | "health") {
            json!({})
        } else {
            self.library.snapshot()
        };
        if matches!(op, "read" | "authorize" | "overwrite") {
            result["overwrite"] = json!(self.yaml);
            result["ignored"] = json!(self.prefix.ignored);
            result["ruleCount"] = json!(self.prefix.len());
            result["dnsCount"] = json!(self.prefix.dns_len());
        }
        result["authorized"] = json!(self.authorized);
        result["report"] = report;
        result["warning"] = json!(warning);
        result["running"] = json!(self.session.is_some());
        result["routes"] = self.session.as_ref().map_or(json!({}), Running::status);
        if op != "health"
            && let Some(s) = &self.session
        {
            result["readings"] = s.readings();
        }
        Ok(result)
    }
}

struct Running {
    trial: bool,
    apps: Apps,
    cancel: watch::Sender<bool>,
    changes: watch::Sender<()>,
    listeners: Vec<JoinHandle<()>>,
    provider: JoinHandle<Result<()>>,
    scheduler: JoinHandle<()>,
    warp: JoinHandle<()>,
    history: History,
}

fn members(nodes: &[crate::config::Node], ids: Option<&Vec<String>>) -> Vec<usize> {
    let selected: HashSet<_> = ids.into_iter().flatten().collect();
    nodes
        .iter()
        .enumerate()
        .filter(|(_, n)| selected.contains(&n.name))
        .map(|(i, _)| i)
        .collect()
}
impl Running {
    async fn start(
        state: &State,
        lib: &Library,
        rules: Live,
        prefix: Arc<Overwrite>,
        owners: Owners,
        trial: Option<u16>,
    ) -> Result<Self> {
        ensure!(
            owners.len() <= 24 && !owners.contains_key(SYSTEM),
            "Invalid agent list"
        );
        ensure!(
            lib.groups()
                .keys()
                .all(|id| id == SYSTEM || owners.contains_key(id)),
            "An assigned agent is missing. Restore it or choose Use System Route."
        );
        let nodes = lib.nodes()?;
        let mode = if lib.warp {
            WarpMode::Auto
        } else {
            WarpMode::Off
        };
        let device = if lib.warp {
            warp::enroll::load(state).unwrap_or_default()
        } else {
            None
        };
        let warp = Arc::new(Warp::new(device));
        let (cancel, shutdown) = watch::channel(false);
        let (changes, updated) = watch::channel(());
        let cisco = cisco::start(true).await?;
        let mut apps = Apps::new();
        let mut ports = vec![];
        let mut listeners = vec![];
        for (i, id) in std::iter::once(SYSTEM)
            .chain(owners.keys().map(String::as_str))
            .enumerate()
        {
            let socket = TcpListener::bind((inbound::LOCAL, 0)).await?;
            let port = socket.local_addr()?.port();
            let ids = lib.groups().get(id);
            let parent = if ids.is_none() {
                Some(apps[SYSTEM].clone())
            } else {
                None
            };
            let cfg = Config::pool(port, nodes.clone(), id.into(), members(&nodes, ids), mode);
            let gateway = Arc::new(configured(
                Arc::new(cfg),
                warp.clone(),
                prefix.clone(),
                cisco.clone(),
            ));
            if id != SYSTEM {
                ports.push((owners[id].clone(), port))
            }
            let app = Arc::new(App {
                overwrite_file: None,
                view: RwLock::new(View {
                    overwrite: prefix.clone(),
                    cisco: cisco.clone(),
                    parent,
                    rules: Some((rules.clone(), lib.level, id != SYSTEM)),
                    gateway,
                    mode: Mode::Auto,
                    active: None,
                    generation: 1,
                    serial: ((i as u64 + 1) << 48) + 1,
                    verified_at: None,
                    reason: "starting",
                    healthy: 0,
                    warp_candidates: 0,
                    warp_status: if lib.warp { "preparing" } else { "disabled" },
                    last_probe: None,
                    online: true,
                    captured: false,
                }),
                stats: Counts::default(),
                tickets: Default::default(),
                stop_receipts: Default::default(),
                state: state.clone(),
                file: PathBuf::new(),
                epoch: AtomicU64::new(1),
            });
            listeners.push(tokio::spawn(inbound::serve(
                socket,
                app.clone(),
                shutdown.clone(),
            )));
            apps.insert(id.into(), app);
        }
        // Every listener already rejects unmatched public proxy traffic.
        // A broken dedicated route must never prevent its rule being installed.
        let system = apps[SYSTEM].clone();
        let port = system.current().gateway.cfg.port;
        let mut controller = crate::capture::Controller::desktop(port, ports, trial).await?;
        let mut stop = shutdown;
        let provider = tokio::spawn(async move {
            tokio::select! {
                _=stop.changed()=>{controller.detach();controller.drain().await},
                result=controller.monitor()=>result
            }
        });
        let history = History::default();
        let scheduler = tokio::spawn(schedule(apps.clone(), updated, history.clone()));
        let warp = tokio::spawn(driver::background_warp(system, lib.warp));
        Ok(Self {
            trial: trial.is_some(),
            apps,
            cancel,
            changes,
            listeners,
            provider,
            scheduler,
            warp,
            history,
        })
    }
    fn install(&self, prefix: Arc<Overwrite>) {
        // Block new connections on every listener until all views agree.
        let mut views: Vec<_> = self
            .apps
            .values()
            .map(|a| a.view.write().unwrap())
            .collect();
        for v in &mut views {
            v.overwrite = prefix.clone();
            v.gateway.dns.set_active(None);
            v.gateway = v.fresh_gateway(v.gateway.cfg.clone());
            v.gateway.dns.set_active(v.active);
            v.generation += 1;
            v.serial += 1;
        }
        self.history.lock().unwrap().clear();
        let _ = self.changes.send(());
    }
    fn apply(&self, lib: &Library, nodes: &[crate::config::Node]) {
        let mut changed = false;
        let mut clear = false;
        for (id, app) in &self.apps {
            let ids = lib.groups().get(id);
            let selected = members(nodes, ids);
            let mut v = app.view.write().unwrap();
            if let Some((_, level, _)) = &mut v.rules
                && *level != lib.level
            {
                *level = lib.level;
                if id == SYSTEM {
                    v.serial += 1
                }
            }
            let cfg = &v.gateway.cfg;
            let same = cfg
                .nodes
                .iter()
                .map(|n| &n.name)
                .eq(nodes.iter().map(|n| &n.name));
            if same && selected == cfg.members && ids.is_none() == v.parent.is_some() {
                continue;
            }
            changed = true;
            clear |= !same;
            let active = v.active.and_then(|p| {
                selected
                    .iter()
                    .find(|&&i| nodes[i].name == v.name(p))
                    .map(|&index| Path {
                        index,
                        warp: p.warp,
                    })
            });
            let cfg = Config::pool(cfg.port, nodes.to_vec(), id.clone(), selected, cfg.warp);
            v.gateway.dns.set_active(None);
            v.gateway = v.fresh_gateway(Arc::new(cfg));
            v.gateway.dns.set_active(active);
            v.parent = ids.is_none().then(|| self.apps[SYSTEM].clone());
            v.active = active;
            v.serial += 1;
            v.generation += 1;
            if active.is_none() {
                v.last_probe = None;
                v.verified_at = None;
                v.reason = "membership_changed"
            }
        }
        if clear {
            self.history.lock().unwrap().clear()
        }
        if changed {
            let _ = self.changes.send(());
        }
    }
    fn readings(&self) -> Value {
        let view = self.apps[SYSTEM].current();
        let now = epoch();
        let mut readings = json!({});
        for (p, (at, sample)) in self.history.lock().unwrap().iter() {
            if now.saturating_sub(*at) < 180
                && let Some(n) = view.gateway.cfg.nodes.get(p.index)
            {
                readings[&n.name][p.ingress()] = json!({"at":at,"ms":sample.map(|s|s.ms)});
            }
        }
        readings
    }
    fn status(&self) -> Value {
        let mut routes = json!({});
        for (id, app) in &self.apps {
            let v = app.current();
            if v.parent.is_some() {
                continue;
            }
            let stats = &app.stats;
            routes[id] = json!({"node":v.active.map(|p|v.name(p)),"ms":v.last_probe,
                "ingress":v.active.map(|p|p.ingress()),"reason":v.reason,"online":v.online,
                "verified":v.active.is_some()&&v.verified_at.is_some()&&v.online,
                "observed":stats.observed.load(Relaxed)==v.serial,
                "uploaded":stats.uploaded.load(Relaxed),"downloaded":stats.downloaded.load(Relaxed)});
        }
        routes
    }
    async fn stop(self) -> Result<()> {
        self.scheduler.abort();
        self.warp.abort();
        let _ = self.cancel.send(true);
        let result = self.provider.await;
        for job in self.listeners {
            job.abort();
            let _ = job.await;
        }
        result?
    }
}

// A round memoizes successes and failures, including across overlapping groups.
// Verification is deliberately separate and always enters that group's port.
#[derive(Clone)]
struct Round {
    source: Sources,
    probes: Arc<measure::Probes>,
    slots: Arc<Semaphore>,
    cache: Arc<Mutex<HashMap<Path, Cell>>>,
    history: History,
    now: Duration,
    sweep: bool,
    warp: bool,
}
impl Round {
    async fn sample(&self, p: Path) -> Option<Sample> {
        let cell = self.cache.lock().unwrap().entry(p).or_default().clone();
        *cell
            .get_or_init(|| async {
                let score = self.probes.measure(p).await;
                self.history.lock().unwrap().insert(p, (epoch(), score));
                score
            })
            .await
    }
    async fn batch(&self, paths: &[Path]) -> Vec<(Path, Sample)> {
        let mut scores: Vec<_> = stream::iter(paths.iter().copied())
            .map(|p| async move { self.sample(p).await.map(|s| (p, s)) })
            .buffer_unordered(FANOUT)
            .filter_map(std::future::ready)
            .collect()
            .await;
        scores.sort_by_key(|(p, s)| (s.site, s.ns, p.warp, p.index));
        scores
    }
}
#[derive(Default)]
struct Cursor {
    policy: Policy,
    generation: u64,
    hot: Vec<Path>,
    business: u64,
    offset: usize,
    failed: Option<Path>,
}
fn eligible(v: &View, warp: bool) -> Vec<Path> {
    let mut paths: Vec<_> = v
        .gateway
        .cfg
        .members
        .iter()
        .map(|&i| Path::plain(i))
        .collect();
    if warp {
        paths.extend(v.gateway.cfg.members.iter().map(|&i| Path::warp(i)))
    }
    paths
}

fn spare(v: &View, hot: &[Path], warp: bool) -> Vec<Path> {
    let Some(active) = v.active else {
        return vec![];
    };
    let opposite = Path {
        warp: !active.warp,
        ..active
    };
    let mut result = Vec::new();
    let mate = (warp && active.warp).then_some(opposite);
    for p in mate
        .into_iter()
        .chain(hot.iter().copied())
        .chain(v.gateway.cfg.members.iter().map(|&i| Path::plain(i)))
    {
        if p != active
            && (!p.warp || warp)
            && v.gateway.cfg.members.contains(&p.index)
            && !result.contains(&p)
        {
            result.push(p);
            if result.len() == 2 {
                break;
            }
        }
    }
    result
}
fn cold_budget(mut candidates: Vec<Path>, offset: &mut usize, history: &History) -> HashSet<Path> {
    let mut seen = HashSet::new();
    candidates.retain(|p| seen.insert(*p));
    if candidates.is_empty() {
        return HashSet::new();
    }
    let n = candidates.len();
    candidates.rotate_left(*offset % n);
    *offset = (*offset + 6) % n;
    let samples = history.lock().unwrap();
    candidates.sort_by_cached_key(|p| samples.get(p).map(|(at, _)| *at));
    candidates.into_iter().take(6).collect()
}
fn last_file(v: &View) -> String {
    format!("last-{}.json", v.gateway.cfg.group)
}
fn previous(app: &App, v: &View, warp: bool) -> Option<Path> {
    let (id, via) = app.state.load::<(String, bool)>(&last_file(v)).ok()??;
    let index = *v
        .gateway
        .cfg
        .members
        .iter()
        .find(|&&i| v.gateway.cfg.nodes[i].name == id)?;
    Some(Path {
        index,
        warp: via && warp,
    })
}
impl Cursor {
    async fn commit(
        &mut self,
        r: &Round,
        app: &App,
        v: &View,
        p: Path,
        s: Sample,
        reason: &'static str,
    ) -> bool {
        if !v.gateway.cfg.members.contains(&p.index) {
            return false;
        }
        let Ok(_slot) = r.slots.acquire().await else {
            return false;
        };
        let began = Instant::now();
        if !matches!(
            timeout(TIMEOUT, inbound::verify(app, v.gateway.clone(), p, s.site)).await,
            Ok(Ok(()))
        ) || began.elapsed() >= TIMEOUT
            || route_source() != Some(r.source)
        {
            return false;
        }
        let mut live = app.view.write().unwrap();
        if live.generation != v.generation || live.parent.is_some() {
            return false;
        }
        live.active = Some(p);
        live.gateway.dns.set_active(Some(p));
        live.reason = reason;
        live.serial += 1;
        live.last_probe = Some(s.ms);
        live.verified_at = Some(epoch());
        live.online = true;
        self.policy.committed(r.now);
        self.failed = None;
        self.offset = 0;
        self.business = app.business_events();
        drop(live);
        let _ = app.state.save(&last_file(v), &(v.name(p), p.warp));
        true
    }
    async fn check(&mut self, r: &Round, app: &App, extra: &HashSet<Path>) {
        let v = app.current();
        if v.parent.is_some() || v.gateway.cfg.members.is_empty() {
            return;
        }
        if v.generation != self.generation {
            *self = Self {
                generation: v.generation,
                ..Default::default()
            };
            if v.active.is_some() {
                self.policy.committed(r.now)
            }
        }
        let mut priority = vec![];
        if let Some(active) = v.active {
            let score = r.sample(active).await;
            if route_source() != Some(r.source) {
                return;
            }
            let okay = score.is_some() || app.recent(v.serial, self.business);
            self.business = app.business_events();
            if !self.policy.failed(r.now, okay) {
                if let Some(reference) = score {
                    let mut live = app.view.write().unwrap();
                    if live.generation != v.generation {
                        return;
                    }
                    live.last_probe = Some(reference.ms);
                }
                if !r.sweep {
                    return;
                }
                let mut paths = spare(&v, &self.hot, r.warp);
                paths.extend(
                    extra
                        .iter()
                        .copied()
                        .filter(|p| *p != active && v.gateway.cfg.members.contains(&p.index)),
                );
                let mut seen = HashSet::new();
                paths.retain(|p| seen.insert(*p));
                let scores = r.batch(&paths).await;
                self.hot = scores
                    .iter()
                    .filter(|(_, s)| {
                        score.is_some_and(|a| {
                            a.site == s.site && a.ns.saturating_sub(s.ns) >= 30_000_000
                        })
                    })
                    .chain(scores.iter())
                    .map(|(p, _)| *p)
                    .take(2)
                    .collect();
                let pairs = scores.iter().filter_map(|&(p, s)| Some((p, score?, s)));
                if let Some((p, s)) = self.policy.vote(r.now, active, pairs) {
                    self.commit(r, app, &v, p, s, "faster").await;
                }
                return;
            }
            self.failed = Some(active);
            priority = spare(&v, &self.hot, r.warp);
            if r.warp && !active.warp {
                priority.insert(0, Path::warp(active.index))
            }
            let mut live = app.view.write().unwrap();
            if live.generation != v.generation {
                return;
            }
            live.active = None;
            live.gateway.dns.set_active(None);
            live.verified_at = None;
            live.last_probe = None;
            live.serial += 1;
            live.reason = "unavailable";
        } else if self.offset == 0
            && self.failed.is_none()
            && let Some(saved) = previous(app, &v, r.warp)
        {
            if let Some(s) = r.sample(saved).await
                && self.commit(r, app, &v, saved, s, "restored").await
            {
                return;
            }
            priority.push(saved);
        }
        let mut paths = eligible(&v, r.warp);
        if self.failed.is_none() {
            measure::startup_order(&v.gateway.cfg, &mut paths);
        }
        let n = paths.len();
        paths.rotate_left(self.offset % n);
        paths.retain(|p| !priority.contains(p) && Some(*p) != v.active);
        if self.failed.is_some() {
            priority.extend(paths);
            paths = priority
        }
        for batch in paths.chunks(FANOUT) {
            if self.failed.is_none() {
                // Keep peers progressing while the listener confirms a
                // winner. Dropping the set cancels outstanding measurements.
                let mut jobs = tokio::task::JoinSet::new();
                for &p in batch {
                    let round = r.clone();
                    jobs.spawn(async move { (p, round.sample(p).await) });
                }
                while let Some(result) = jobs.join_next().await {
                    if route_source() != Some(r.source) {
                        return;
                    }
                    if let Ok((p, Some(s))) = result
                        && self.commit(r, app, &v, p, s, "available").await
                    {
                        return;
                    }
                }
            } else {
                let scores = r.batch(batch).await;
                if route_source() != Some(r.source) {
                    return;
                }
                for (p, s) in scores {
                    if self.commit(r, app, &v, p, s, "failover").await {
                        return;
                    }
                }
            }
            self.offset = (self.offset + batch.len()) % n;
        }
        let mut live = app.view.write().unwrap();
        if live.generation == v.generation {
            live.reason = "unavailable"
        }
    }
}
async fn schedule(apps: Apps, mut changes: watch::Receiver<()>, history: History) {
    let mut cursors: BTreeMap<String, Cursor> = apps
        .keys()
        .map(|k| (k.clone(), Cursor::default()))
        .collect();
    let origin = Instant::now();
    let slots = Arc::new(Semaphore::new(FANOUT));
    let mut tick = tokio::time::interval(Duration::from_secs(CHECK));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut network = route_source();
    let mut cold = 0;
    let mut next_sweep = Duration::from_secs(60);
    loop {
        let now = tokio::select! {
            t=tick.tick()=>t.duration_since(origin),
            _=changes.changed()=>origin.elapsed(),
        };
        let current = route_source();
        if network != current || current.is_none() {
            if network != current {
                apps[SYSTEM].current().gateway.warp.reset_network();
                history.lock().unwrap().clear();
                for app in apps.values() {
                    let mut v = app.view.write().unwrap();
                    v.active = None;
                    v.gateway.dns.set_active(None);
                    v.last_probe = None;
                    v.online = current.is_some();
                    v.generation += 1;
                    v.serial += 1;
                    v.reason = "network_changed";
                    v.verified_at = None;
                    v.gateway = v.fresh_gateway(v.gateway.cfg.clone());
                }
            }
            network = current;
        }
        let Some(source) = current else { continue };
        let gateway = apps[SYSTEM].current().gateway;
        let warp = gateway.warp.ready().await;
        let sweep = now >= next_sweep;
        let mut extra = HashSet::new();
        if sweep {
            next_sweep = now + Duration::from_secs(60);
            let mut remaining = vec![];
            let mut priority = HashSet::new();
            for (id, app) in &apps {
                let v = app.current();
                if let Some(active) = v.active {
                    priority.insert(active);
                    priority.extend(spare(&v, &cursors[id].hot, warp));
                    remaining.extend(eligible(&v, warp));
                }
            }
            remaining.retain(|p| !priority.contains(p));
            // Prefer the oldest unfinished work. The cursor breaks ties
            // fairly when several groups share a newly imported pool.
            extra = cold_budget(remaining, &mut cold, &history);
        }
        // Share measurements only where the verified DNS carrier is the
        // same. Each group still verifies through its own ingress.
        let mut caches = HashMap::new();
        let rounds: BTreeMap<_, _> = apps
            .iter()
            .map(|(id, app)| {
                let v = app.current();
                let cache = caches
                    .entry(v.active)
                    .or_insert_with(|| Arc::new(Mutex::new(HashMap::new())))
                    .clone();
                (
                    id.clone(),
                    Round {
                        source,
                        probes: measure::Probes::new(v.gateway, v.active, slots.clone()),
                        slots: slots.clone(),
                        cache,
                        history: history.clone(),
                        now,
                        sweep,
                        warp,
                    },
                )
            })
            .collect();
        let jobs = cursors
            .iter_mut()
            .map(|(id, c)| c.check(&rounds[id], &apps[id], &extra));
        tokio::select! {
            _=changes.changed()=>{tick.reset_immediately();}
            _=timeout(Duration::from_secs(CHECK-1),join_all(jobs))=>{}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::Level;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn bounded_rotation() {
        for n in [10, 100, 1000] {
            let mut offset = 0;
            let mut union = HashSet::new();
            let started = Instant::now();
            for _ in 0..n {
                let cold = cold_budget(
                    (3..n).chain(3..n).map(Path::plain).collect(),
                    &mut offset,
                    &History::default(),
                );
                assert_eq!(cold.len(), 6);
                union.extend(cold);
            }
            assert_eq!(union.len(), n - 3);
            println!(
                "servers={n} steady checks/min=12 unique cold=6 average scheduler us={}",
                started.elapsed().as_micros() / n as u128
            );
        }
    }

    fn usage() -> (i64, i64) {
        // SAFETY: getrusage fills the provided record on success.
        let mut u = std::mem::MaybeUninit::<libc::rusage>::uninit();
        assert_eq!(
            unsafe { libc::getrusage(libc::RUSAGE_SELF, u.as_mut_ptr()) },
            0
        );
        let r = unsafe { u.assume_init() };
        let micros = |v: libc::timeval| v.tv_sec * 1_000_000 + i64::from(v.tv_usec);
        (micros(r.ru_utime) + micros(r.ru_stime), r.ru_maxrss)
    }
    async fn marker(port: u16, expected: &str) -> Result<()> {
        let mut io = tokio::net::TcpStream::connect((inbound::LOCAL, port)).await?;
        io.write_all(b"CONNECT node.test:443 HTTP/1.1\r\nHost: node.test\r\n\r\n")
            .await?;
        let mut buf = Vec::new();
        while !buf.ends_with(b"\r\n\r\n") && buf.len() < 512 {
            buf.push(io.read_u8().await?)
        }
        ensure!(buf.starts_with(b"HTTP/1.1 200"), "Proxy rejected CONNECT");
        let hash = crate::config::node::hex_bytes(&std::env::var("ATOMHOP_TEST_PIN")?)?;
        let pin = crate::tls::Pin::Certificate(hash.try_into().unwrap());
        let connector = tokio_rustls::TlsConnector::from(Arc::new(crate::tls::config(Some(pin))));
        let mut tls = connector
            .connect(crate::tls::name("node.test")?, io)
            .await?;
        tls.write_all(b"GET /test HTTP/1.1\r\nHost: node.test\r\nConnection: close\r\n\r\n")
            .await?;
        tls.flush().await?;
        buf.clear();
        while !buf.ends_with(b"\r\n\r\n") && buf.len() < 4096 {
            buf.push(tls.read_u8().await?)
        }
        ensure!(
            buf.starts_with(b"HTTP/1.1 204")
                && String::from_utf8_lossy(&buf).contains(&format!("X-Fixture: {expected}\r\n")),
            "Incorrect HTTPS exit marker"
        );
        Ok(())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "run only from tests/macos/guard.py workspace"]
    async fn isolated_workspace() -> Result<()> {
        ensure!(
            std::env::var("ATOMHOP_LOOPBACK_LAB")? == "1",
            "Fixture required"
        );
        let state = State::open(std::env::var("ATOMHOP_STATE_DIR")?.into(), true)?;
        let mut lib = Library::default();
        let data = std::fs::read(std::env::var("ATOMHOP_TEST_CONFIG")?)?;
        lib.merge(&data, "Fixtures", false)?;
        let nodes = lib.nodes()?;
        ensure!(
            nodes
                .iter()
                .all(|n| n.addr.ip().is_some_and(|ip| ip.is_loopback())),
            "Only local servers"
        );
        let a = nodes[0].name.clone();
        let b = nodes[1].name.clone();
        lib.level = Level::Full;
        lib.set_group(SYSTEM, Some(vec![a.clone()]))?;
        lib.set_group("agent", Some(vec![b.clone()]))?;
        let owners = BTreeMap::from([
            ("agent".into(), vec!["org.example.agent".into()]),
            (
                "editor".into(),
                vec![
                    "org.example.editor".into(),
                    "/Applications/Editor.app/*".into(),
                ],
            ),
        ]);
        crate::capture::Controller::authorize().await?;
        let mut session = Running::start(
            &state,
            &lib,
            coverage::fixture(),
            Default::default(),
            owners,
            Some(100),
        )
        .await?;
        let sys = &session.apps[SYSTEM];
        let agent = &session.apps["agent"];
        let editor = &session.apps["editor"];
        let ports = [sys, agent, editor].map(|app| app.current().gateway.cfg.port);
        timeout(Duration::from_secs(8), async {
            while sys.current().active.is_none() || agent.current().active.is_none() {
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await?;
        assert_eq!(sys.stats.uploaded.load(Relaxed), 0);
        assert_eq!(agent.stats.downloaded.load(Relaxed), 0);
        assert!(Arc::ptr_eq(&editor.effective(), sys));
        marker(ports[0], "trojan").await?;
        marker(ports[2], "trojan").await?;
        assert_eq!(agent.stats.uploaded.load(Relaxed), 0);
        marker(ports[1], "anytls").await?;
        let target = Target::new("example.test", 22)?;
        assert_eq!(agent.route(&target, None)?.path, Some(Path::plain(1)));
        assert!(
            agent
                .route(&Target::new("10.0.0.1", 22)?, None)?
                .path
                .is_none()
        );
        // A single prefix applies to all listeners without disturbing a
        // verified exit. The provider may supply both an IP and TLS name.
        let prefix=Arc::new(Overwrite::parse(b"rules:\n - IP-CIDR,192.0.2.0/24,DIRECT\n - DOMAIN,api.test,PROXY\n - DOMAIN-SUFFIX,example.test,DIRECT\n - DOMAIN,blocked.test,REJECT\n - DOMAIN,localhost,PROXY\n - MATCH,DIRECT")?);
        session.install(prefix);
        let ip = Target::new("192.0.2.2", 443)?;
        let public = Target::new("203.0.113.15", 443)?;
        let hint = Target::new("api.test", 443)?;
        for (listener, i) in [(sys, 0), (agent, 1)] {
            assert!(!listener.provider_route(&ip, Some(&hint))?.0.proxied());
            assert!(!listener.provider_route(&public, Some(&target))?.0.proxied());
            assert!(!listener.route(&target, None)?.proxied());
            assert!(
                !listener
                    .route(&Target::new("localhost", 443)?, None)?
                    .proxied()
            );
            assert!(
                listener
                    .route(&Target::new("blocked.test", 443)?, None)
                    .is_err()
            );
            assert_eq!(listener.route(&hint, None)?.path, Some(Path::plain(i)));
            assert_eq!(listener.route(&public, None)?.path, Some(Path::plain(i)));
        }
        marker(ports[0], "trojan").await?;
        marker(ports[1], "anytls").await?;
        session.install(Default::default());
        assert!(agent.route(&target, None)?.proxied());
        // Exercise the real 15 s cadence once. No replacement of the
        // scheduler, measurement or proof code during this window.
        let signal = |action: &'static str| async move {
            std::fs::write(action, b"")?;
            timeout(Duration::from_secs(2), async {
                while !std::path::Path::new(&format!("{action}-ack")).exists() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await?;
            Ok::<_, anyhow::Error>(())
        };
        lib.set_group("agent", Some(vec![a.clone(), b.clone()]))?;
        session.apply(&lib, &nodes);
        tokio::time::sleep(Duration::from_millis(150)).await;
        signal("block").await?;
        let began = Instant::now();
        timeout(Duration::from_secs(45), async {
            while agent.current().active != Some(Path::plain(0)) {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await?;
        marker(ports[1], "trojan").await?;
        println!(
            "Wall-clock peer failure to new marked request: {} ms",
            began.elapsed().as_millis()
        );
        assert_eq!(sys.current().active, Some(Path::plain(0)));
        signal("recover").await?;
        lib.level = Level::Minimal;
        session.apply(&lib, &nodes);
        assert!(sys.route(&target, None)?.path.is_none());
        assert!(agent.route(&target, None)?.path.is_some());
        // ProxyBridge may deliver only the address on a DNS cache hit.
        // A visible TLS hostname restores policy matching without rewriting
        // direct destinations or weakening a dedicated route.
        let address = Target::new("8.8.8.8", 443)?;
        let listed = Target::new("github.com", 443)?;
        let other = Target::new("example.test", 443)?;
        let (r, dst) = sys.provider_route(&address, Some(&listed))?;
        assert_eq!(r.path, Some(Path::plain(0)));
        assert_eq!(dst, &listed);
        let (r, dst) = sys.provider_route(&address, Some(&other))?;
        assert!(r.path.is_none());
        assert_eq!(dst, &address);
        let (r, dst) = agent.provider_route(&address, Some(&other))?;
        assert!(r.path.is_some());
        assert_eq!(dst, &other);
        lib.set_group("agent", Some(vec![]))?;
        session.apply(&lib, &nodes);
        for host in ["example.test", "github.com", "8.8.8.8"] {
            assert!(agent.route(&Target::new(host, 22)?, None).is_err());
        }
        assert!(agent.provider_route(&address, Some(&listed)).is_err());
        assert!(agent.provider_route(&address, Some(&other)).is_err());
        assert!(marker(ports[1], "trojan").await.is_err());
        assert_eq!(sys.current().active, Some(Path::plain(0)));
        lib.level = Level::Full;
        lib.set_group("agent", None)?;
        session.apply(&lib, &nodes);
        marker(ports[1], "trojan").await?;
        // Controlled clock below, with real gateway probes, listener verifications
        // and independent HTTPS exit markers. Suppress the wall-clock driver.
        session.scheduler.abort();
        let _ = (&mut session.scheduler).await;
        lib.set_group("agent", Some(vec![a, b]))?;
        session.apply(&lib, &nodes);
        let mut cursor = Cursor::default();
        let slots = Arc::new(Semaphore::new(FANOUT));
        let round = |seconds| {
            let current = agent.current();
            Round {
                source: route_source().unwrap(),
                probes: measure::Probes::new(current.gateway, current.active, slots.clone()),
                slots: slots.clone(),
                cache: Default::default(),
                history: History::default(),
                now: Duration::from_secs(seconds),
                sweep: false,
                warp: false,
            }
        };
        let empty = HashSet::new();
        let r = round(0);
        let p = Path::plain(0);
        let (x, y) = tokio::join!(r.sample(p), r.sample(p));
        assert_eq!(x, y);
        assert!(x.is_some());
        assert_eq!(r.cache.lock().unwrap().len(), 1);
        // A healthy server's score cannot substitute for proof at the agent port.
        let mut wrong = agent.current();
        wrong.gateway = sys.current().gateway;
        assert!(
            !cursor
                .commit(&r, agent, &wrong, p, x.unwrap(), "invalid")
                .await
        );
        assert!(agent.current().active.is_none());
        // A retired preference and a never-finishing second sample cannot
        // delay the first available route. The listener still has to prove A.
        state.save(&last_file(&agent.current()), &("retired", false))?;
        let pending = Cell::default();
        r.cache
            .lock()
            .unwrap()
            .insert(Path::plain(1), pending.clone());
        tokio::select! {
            biased;
            _ = pending.get_or_init(std::future::pending) => panic!("unexpected peer completion"),
            result = timeout(TIMEOUT, Box::pin(cursor.check(&r, agent, &empty))) => result?,
        }
        assert_eq!(agent.current().active, Some(p));
        assert_eq!(agent.current().reason, "available");
        marker(ports[1], "trojan").await?;
        let mut elapsed = Vec::new();
        for turn in 0..30 {
            let start = Instant::now();
            let original = agent.current().active.unwrap();
            let fail = |t| {
                let r = round(t);
                r.cache
                    .lock()
                    .unwrap()
                    .insert(original, Arc::new(OnceCell::new_with(Some(None))));
                r
            };
            cursor.business = agent.business_events();
            cursor.check(&fail(turn * 45 + 15), agent, &empty).await;
            assert_eq!(agent.current().active, Some(original));
            cursor.check(&fail(turn * 45 + 30), agent, &empty).await;
            let now = agent.current().active.unwrap();
            assert_ne!(original, now);
            marker(ports[1], if now.index == 0 { "trojan" } else { "anytls" }).await?;
            elapsed.push(30000 - (turn * 499) + start.elapsed().as_millis() as u64);
            assert_eq!(sys.current().active, Some(Path::plain(0)));
        }
        elapsed.sort_unstable();
        println!(
            "30 controlled-clock faults, real backup probes and HTTPS markers, p95={}ms, failures=0",
            elapsed[28]
        );
        assert!(elapsed[28] <= 45000);
        // Exercise the same bounded batch path on progressively larger pools.
        // Extra slots use independent IDs backed by the same two lab endpoints.
        for n in [10usize, 100, 1000] {
            let start_cpu = usage();
            let start = Instant::now();
            let pool: Vec<_> = (0..n)
                .map(|i| {
                    let mut node = nodes[i % 2].clone();
                    node.name = format!("fixture-{i}");
                    node.index = i + 1;
                    node
                })
                .collect();
            {
                let mut v = agent.view.write().unwrap();
                let cfg = Config::pool(
                    ports[1],
                    pool,
                    "agent".into(),
                    (0..n).collect(),
                    WarpMode::Off,
                );
                v.gateway = Arc::new(Gateway::new(Arc::new(cfg), v.gateway.warp.clone()));
                v.generation += 1;
                v.active = Some(Path::plain(0));
            }
            let mut c = Cursor::default();
            let mut total = 0;
            for t in 1..=4 {
                let mut r = round(t * 15);
                let mut extra = HashSet::new();
                if t == 4 {
                    r.sweep = true;
                    extra = cold_budget(
                        (3..n).map(Path::plain).collect(),
                        &mut 0,
                        &History::default(),
                    );
                }
                c.check(&r, agent, &extra).await;
                total += r.cache.lock().unwrap().len();
            }
            assert_eq!(total, 12);
            let (cpu, peak) = usage();
            let begin = Instant::now();
            for t in [75, 90] {
                let r = round(t);
                r.cache
                    .lock()
                    .unwrap()
                    .insert(Path::plain(0), Arc::new(OnceCell::new_with(Some(None))));
                c.check(&r, agent, &empty).await;
            }
            assert_ne!(agent.current().active, Some(Path::plain(0)));
            println!(
                "scale={n} unique_checks={total} fanout_limit={FANOUT} cpu_us={} peak_bytes={peak} switch_work_ms={} elapsed_ms={}",
                cpu - start_cpu.0,
                begin.elapsed().as_millis(),
                start.elapsed().as_millis()
            );
        }
        session.stop().await?;
        for port in ports {
            assert!(TcpListener::bind((inbound::LOCAL, port)).await.is_ok())
        }
        Ok(())
    }
}
