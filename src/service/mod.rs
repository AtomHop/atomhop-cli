#[cfg(target_os = "macos")]
mod cisco;
mod control;
use crate::config::overwrite::Overwrite;
#[cfg(all(target_os = "macos", any(not(feature = "cli"), test)))]
pub mod desktop;
mod driver;
pub mod embedded;
mod measure;
use crate::error;
use crate::{
    config::{Config, Decision, WarpMode},
    datagram::Datagram,
    inbound,
    protocol::{self, BoxIo, Gateway, Path, Warp},
    selection::Mode,
    state::{State, epoch},
    target::Target,
    warp,
};
use anyhow::{Context, Result, bail, ensure};
pub use control::{Command, send};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    task::{Context as Cx, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpListener,
    sync::{mpsc, oneshot, watch},
};

#[derive(Clone)]
pub struct Route {
    gateway: Arc<Gateway>,
    path: Option<Path>,
    pub serial: u64,
}

impl Route {
    pub(crate) fn proxied(&self) -> bool {
        self.path.is_some()
    }
    pub async fn tcp(&self, target: &Target) -> Result<BoxIo> {
        match self.path {
            Some(path) => self.gateway.tcp(path, target, false).await,
            None => protocol::direct(target).await,
        }
    }
    pub async fn udp(&self, target: &Target) -> Result<Datagram> {
        match self.path {
            Some(path) => self.gateway.udp(path, target, false).await,
            None => Datagram::direct(target.resolve(None).await?[0]).await,
        }
    }
}
#[derive(Clone)]
struct View {
    overwrite: Arc<Overwrite>,
    #[cfg(target_os = "macos")]
    cisco: cisco::Live,
    rules: Option<(
        crate::workspace::coverage::Live,
        crate::workspace::Level,
        bool,
    )>,
    parent: Option<Arc<App>>,
    gateway: Arc<Gateway>,
    mode: Mode,
    active: Option<Path>,
    generation: u64,
    serial: u64,
    verified_at: Option<u64>,
    reason: &'static str,
    healthy: usize,
    warp_candidates: usize,
    warp_status: &'static str,
    last_probe: Option<u32>,
    online: bool,
    captured: bool,
}

fn configured(
    cfg: Arc<Config>,
    warp: Arc<Warp>,
    policy: Arc<Overwrite>,
    #[cfg(target_os = "macos")] cisco: cisco::Live,
) -> Gateway {
    let mut gateway = Gateway::new(cfg, warp);
    #[cfg(target_os = "macos")]
    gateway.dns.configure(
        policy,
        Arc::new(move |t| cisco.read().unwrap().decision(t, None).is_none()),
    );
    #[cfg(not(target_os = "macos"))]
    gateway.dns.configure(policy, Arc::new(|_| true));
    gateway
}
pub async fn probe_gateway(
    cfg: Arc<Config>,
    warp: Arc<Warp>,
    policy: Arc<Overwrite>,
) -> Result<Gateway> {
    #[cfg(target_os = "macos")]
    let cisco = cisco::start(cfg.nodes.iter().any(|n| n.addr.ip().is_none())).await?;
    Ok(configured(
        cfg,
        warp,
        policy,
        #[cfg(target_os = "macos")]
        cisco,
    ))
}
impl View {
    fn fresh_gateway(&self, cfg: Arc<Config>) -> Arc<Gateway> {
        Arc::new(configured(
            cfg,
            self.gateway.warp.clone(),
            self.overwrite.clone(),
            #[cfg(target_os = "macos")]
            self.cisco.clone(),
        ))
    }
    fn exception(&self, target: &Target, hint: Option<&Target>) -> Option<Decision> {
        #[cfg(target_os = "macos")]
        if let Some(d) = self.cisco.read().unwrap().decision(target, hint) {
            return Some(d);
        }
        if target.ip().is_some_and(crate::workspace::coverage::local)
            || matches!(target.host.trim_end_matches('.'), "localhost")
            || target.host.trim_end_matches('.').ends_with(".localhost")
            || target.host.trim_end_matches('.').ends_with(".local")
        {
            return self.rules.is_some().then_some(Decision::Direct);
        }
        self.overwrite.decide(target, hint)
    }
    fn decide(&self, target: &Target) -> Decision {
        if let Some(decision) = self.exception(target, None) {
            return decision;
        }

        match &self.rules {
            Some((policy, level, dedicated)) => {
                policy.read().unwrap().decide(*level, *dedicated, target)
            }
            None => self.gateway.cfg.decide(target),
        }
    }
    fn name(&self, p: Path) -> &str {
        &self.gateway.cfg.nodes[p.index].name
    }
}
pub struct Ticket {
    gateway: Arc<Gateway>,
    path: Path,
    target: Target,
    receipt: oneshot::Sender<Path>,
}
#[derive(Default)]
struct Counts {
    uploaded: AtomicU64,
    downloaded: AtomicU64,
    active_tcp: AtomicU64,
    explicit: AtomicU64,
    transparent: AtomicU64,
    udp: AtomicU64,
    direct: AtomicU64,
    reject: AtomicU64,
    observed: AtomicU64,
    business_events: AtomicU64,
    last_business: AtomicU64,
    transparent_verified: AtomicU64,
}
pub struct App {
    view: RwLock<View>,
    stats: Counts,
    tickets: Mutex<HashMap<SocketAddr, Ticket>>,
    stop_receipts: Mutex<Vec<control::Connection>>,
    state: State,
    file: PathBuf,
    overwrite_file: Option<PathBuf>,
    epoch: AtomicU64,
}
impl App {
    pub(crate) fn effective(self: &Arc<Self>) -> Arc<Self> {
        self.view
            .read()
            .unwrap()
            .parent
            .clone()
            .unwrap_or_else(|| self.clone())
    }
    fn current(&self) -> View {
        self.view.read().unwrap().clone()
    }
    #[cfg(target_os = "macos")]
    pub(crate) fn verified_config(&self) -> Option<Arc<Config>> {
        let v = self.view.read().unwrap();
        (v.online && v.active.is_some()).then(|| v.gateway.cfg.clone())
    }

    pub fn reserve(
        &self,
        key: SocketAddr,
        gateway: Arc<Gateway>,
        path: Path,
        target: Target,
    ) -> oneshot::Receiver<Path> {
        let (tx, rx) = oneshot::channel();
        self.tickets.lock().unwrap().insert(
            key,
            Ticket {
                gateway,
                path,
                target,
                receipt: tx,
            },
        );
        rx
    }
    pub fn take_ticket(&self, key: SocketAddr) -> Option<Ticket> {
        self.tickets.lock().unwrap().remove(&key)
    }
    #[cfg(target_os = "macos")]
    pub(crate) fn provider_listener(&self) -> bool {
        let view = self.view.read().unwrap();
        view.rules.is_some() || view.gateway.cfg.capture.transparent()
    }
    #[cfg(target_os = "macos")]
    pub(crate) fn provider_route<'a>(
        &self,
        ip: &'a Target,
        hint: Option<&'a Target>,
    ) -> Result<(Route, &'a Target)> {
        let view = self.view.read().unwrap();
        let Some(name) = hint else {
            return self
                .route_locked(&view, ip, view.decide(ip))
                .map(|r| (r, ip));
        };
        // Evaluate the IP and the recovered hostname as one ordered list.
        // Preserve the actual destination for direct TCP sockets.
        if let Some(d) = view.exception(ip, Some(name)) {
            let target = if d == Decision::Group { name } else { ip };
            return self.route_locked(&view, target, d).map(|r| (r, target));
        }
        // Preserve fixed IP routes, rejections and explicit CLI bypasses.
        // For System Route an otherwise unmatched IP may match by name.
        let (before, after) = match &view.rules {
            Some((policy, level, dedicated)) => {
                let policy = policy.read().unwrap();
                (
                    policy.decide(*level, *dedicated, ip),
                    policy.decide(*level, *dedicated, name),
                )
            }
            None => (view.gateway.cfg.decide(ip), view.gateway.cfg.decide(name)),
        };
        let (target, decision) = match (before, after) {
            (Decision::Group, Decision::Group | Decision::Reject) => (name, after),
            (Decision::Direct, Decision::Group) if view.rules.is_some() => (name, after),
            _ => (ip, before),
        };
        self.route_locked(&view, target, decision)
            .map(|r| (r, target))
    }
    pub fn route(&self, target: &Target, ticket: Option<Ticket>) -> Result<Route> {
        let view = self.view.read().unwrap();
        if let Some(t) = ticket {
            ensure!(target == &t.target, "probe target mismatch");
            match t.gateway.cfg.decide(target) {
                Decision::Group => {}
                Decision::Fixed(i) => ensure!(t.path.index == i, "probe route mismatch"),
                _ => bail!("probe cannot verify a bypass"),
            }
            let _ = t.receipt.send(t.path);
            return Ok(Route {
                gateway: t.gateway,
                path: Some(t.path),
                serial: view.serial,
            });
        }
        self.route_locked(&view, target, view.decide(target))
    }
    fn route_locked(&self, view: &View, target: &Target, decision: Decision) -> Result<Route> {
        let gateway = &view.gateway;
        let path = match decision {
            Decision::Direct => None,
            Decision::Group if view.active.is_some() => view.active,
            Decision::Fixed(index) if view.active.is_some_and(|p| p.index == index) => view.active,
            _ => {
                self.stats.reject.fetch_add(1, Relaxed);
                bail!("traffic rejected")
            }
        };
        if target.port == gateway.cfg.port && target.ip().is_some_and(|ip| ip.is_loopback()) {
            bail!("proxy loop")
        }
        Ok(Route {
            gateway: gateway.clone(),
            path,
            serial: view.serial,
        })
    }
    pub fn opened(&self, route: &Route, udp: bool, transparent: bool) {
        if transparent {
            self.stats.transparent.fetch_add(1, Relaxed);
        } else {
            self.stats.explicit.fetch_add(1, Relaxed);
        }
        if udp {
            self.stats.udp.fetch_add(1, Relaxed);
        }
        if route.path.is_none() {
            self.stats.direct.fetch_add(1, Relaxed);
        }
    }
    pub fn transferred(&self, route: &Route, down: bool, n: usize) {
        if route.path.is_none() && self.view.read().unwrap().rules.is_some() {
            return;
        }
        let counter = if down {
            &self.stats.downloaded
        } else {
            &self.stats.uploaded
        };
        counter.fetch_add(n as u64, Relaxed);
    }
    pub fn activity(&self, route: &Route, transparent: bool) {
        let view = self.view.read().unwrap();
        if view.serial != route.serial {
            return;
        }
        if transparent {
            self.stats.transparent_verified.store(route.serial, Relaxed);
        }
        if route.path.is_some() && route.path == view.active {
            self.stats.observed.store(route.serial, Relaxed);
            self.stats.last_business.store(epoch(), Relaxed);
            self.stats
                .business_events
                .fetch_add(1, std::sync::atomic::Ordering::Release);
        }
    }
    fn business_events(&self) -> u64 {
        self.stats
            .business_events
            .load(std::sync::atomic::Ordering::Acquire)
    }
    fn recent(&self, serial: u64, since: u64) -> bool {
        self.business_events() != since
            && self.stats.observed.load(Relaxed) == serial
            && epoch().saturating_sub(self.stats.last_business.load(Relaxed)) < 30
    }
    pub fn observe<'a>(
        &'a self,
        route: &'a Route,
        probe: bool,
        transparent: bool,
        io: &'a mut BoxIo,
    ) -> Observed<'a> {
        if !probe {
            self.stats.active_tcp.fetch_add(1, Relaxed);
        }
        Observed {
            app: self,
            route,
            disabled: probe,
            transparent,
            io,
            read_at: 0,
            wrote_at: 0,
            reported_at: 0,
        }
    }
    pub fn status(&self) -> Value {
        let v = self.current();
        let c = &v.gateway.cfg;
        let mode = match v.mode {
            Mode::Auto => "auto",
            Mode::Node(_) => "node",
            Mode::Warp(_) => "warp",
        };
        let warp_active = v.active.is_some_and(|p| p.warp);
        let s = &self.stats;
        json!({
            "schema":1,"version":env!("CARGO_PKG_VERSION"),"platform":std::env::consts::OS,
            "service":"running","online":v.online,"config_generation":v.generation,"route_generation":v.serial,
            "mixed_port":c.port,"bind":"127.0.0.1","selection":mode,"group":c.group,
            "node":v.active.map(|p|v.name(p)),"ingress":v.active.map(|p|p.ingress()),
            "protocol":v.active.map(|p|c.nodes[p.index].kind),
            "proxy_state":if !v.online{"offline"}else if v.active.is_some(){"verified"}else{"reject"},
            "verified_at":v.verified_at,"switch_reason":v.reason,"last_probe_ms":v.last_probe,
            "nodes":c.nodes.len(),"healthy":v.healthy,"skipped":c.skipped,
            "warp":{"state":v.warp_status,
                "identity_ready":matches!(v.warp_status, "identity_ready" | "tunnel_ready" | "tunnel_retry" | "data_retry"),
                "healthy_candidates":v.warp_candidates,"in_use":warp_active},
            "capture":{"backend":crate::capture::backend(&c.capture),"requested":c.capture.transparent(),"attached":v.captured,"targets":c.capture,
                "verified":v.captured&&s.transparent_verified.load(Relaxed)==v.serial,"tun":false,
                "phase":if !c.capture.transparent(){"explicit"}else if v.captured{"attached"}else if v.active.is_none(){"waiting_for_route"}else{"starting"}},
            "traffic":{"uploaded":s.uploaded.load(Relaxed),"downloaded":s.downloaded.load(Relaxed),
                "active_tcp":s.active_tcp.load(Relaxed)},
            "connections":{"explicit":s.explicit.load(Relaxed),"transparent":s.transparent.load(Relaxed),
                "udp":s.udp.load(Relaxed),"direct":s.direct.load(Relaxed),"rejected":s.reject.load(Relaxed)}
        })
    }
}

/// Only traffic observed on both sides of a real user connection can
/// suppress a failure declaration. Probes and old route generations cannot.
pub struct Observed<'a> {
    app: &'a App,
    route: &'a Route,
    disabled: bool,
    transparent: bool,
    io: &'a mut BoxIo,
    read_at: u64,
    wrote_at: u64,
    reported_at: u64,
}
impl Drop for Observed<'_> {
    fn drop(&mut self) {
        if !self.disabled {
            self.app.stats.active_tcp.fetch_sub(1, Relaxed);
        }
    }
}
impl Observed<'_> {
    fn note(&mut self, read: bool, n: usize) {
        if self.disabled {
            return;
        }
        self.app.transferred(self.route, read, n);
        let now = epoch();
        if read {
            self.read_at = now
        } else {
            self.wrote_at = now
        }
        if self.read_at.min(self.wrote_at) > self.reported_at
            && self.read_at.abs_diff(self.wrote_at) <= 15
        {
            self.reported_at = now;
            self.app.activity(self.route, self.transparent);
        }
    }
}
impl AsyncRead for Observed<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Cx<'_>,
        b: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let len = b.filled().len();
        let r = Pin::new(&mut *self.io).poll_read(cx, b);
        if b.filled().len() > len {
            self.note(true, b.filled().len() - len)
        }
        r
    }
}
impl AsyncWrite for Observed<'_> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Cx<'_>,
        b: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let r = Pin::new(&mut *self.io).poll_write(cx, b);
        if let Poll::Ready(Ok(n)) = r
            && n > 0
        {
            self.note(false, n)
        }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Cx<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Cx<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut *self.io).poll_shutdown(cx)
    }
}

// The desktop holds the write end of an anonymous pipe, including during
// startup. A closed pipe can only stop this instance, never a pre-existing one.
fn watch_owner(enabled: bool) -> watch::Receiver<bool> {
    let (tx, rx) = watch::channel(false);
    if enabled {
        std::thread::spawn(move || {
            use std::io::Read;
            let mut input = std::io::stdin().lock();
            while matches!(input.read(&mut [0; 1]), Ok(1)) {}
            let _ = tx.send(true);
        });
    } else {
        // Keep one sender for the lifetime of the consumer.
        tokio::spawn(async move {
            tx.closed().await;
        });
    }
    rx
}

async fn terminate() -> Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate())?;
    let mut hangup = signal(SignalKind::hangup())?;
    tokio::select! { _=term.recv()=>{}, _=hangup.recv()=>{} }
    Ok(())
}

// Never hold the view lock while a slow consumer reads a snapshot.
async fn events(app: Arc<App>, native: Option<std::sync::mpsc::SyncSender<Value>>) {
    use tokio::io::AsyncWriteExt;
    let mut output = native.is_none().then(tokio::io::stdout);
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut previous = Value::Null;
    loop {
        ticker.tick().await;
        let current = app.status();
        if current == previous {
            continue;
        }
        if let Some(sender) = &native {
            use std::sync::mpsc::TrySendError;
            match sender.try_send(current.clone()) {
                Ok(()) => (),
                Err(TrySendError::Full(_)) => {
                    previous = Value::Null;
                    continue;
                }
                Err(TrySendError::Disconnected(_)) => return,
            }
        } else if let Some(sink) = &mut output {
            let Ok(mut frame) = serde_json::to_vec(&current) else {
                return;
            };
            frame.push(b'\n');
            if sink.write_all(&frame).await.is_err() || sink.flush().await.is_err() {
                return;
            }
        }
        previous = current;
    }
}

enum Host {
    CommandLine {
        supervised: bool,
        stream: bool,
        overwrite: Option<PathBuf>,
    },
    Native(embedded::Host),
}

impl Host {
    async fn cancelled(&mut self) -> Result<()> {
        match self {
            Self::Native(host) => {
                let _ = host.stop.changed().await;
            }
            Self::CommandLine { supervised, .. } => {
                let mut owner = watch_owner(*supervised);
                tokio::select! {
                    _=owner.changed()=>{},
                    result=terminate()=>return result,
                    _=tokio::signal::ctrl_c()=>{},
                }
            }
        }
        Ok(())
    }
}

pub async fn serve(
    file: PathBuf,
    state: State,
    consent: bool,
    transport: warp::Transport,
    supervised: bool,
    stream: bool,
    overwrite: Option<PathBuf>,
) -> Result<()> {
    run(
        file,
        state,
        consent,
        transport,
        Host::CommandLine {
            supervised,
            stream,
            overwrite,
        },
    )
    .await
}

async fn run(
    file: PathBuf,
    state: State,
    consent: bool,
    transport: warp::Transport,
    mut host: Host,
) -> Result<()> {
    let _guard = state.lock("instance.lock")?;
    let native = matches!(host, Host::Native(_));
    if native {
        state.read_profile()?;
    }
    let overwrite_file = match &host {
        Host::CommandLine { overwrite, .. } => overwrite.clone(),
        Host::Native(_) => None,
    };
    let overwrite = Arc::new(Overwrite::read(overwrite_file.as_deref())?);
    let cfg = Config::read(&file)?;
    cfg.report_skipped();
    #[cfg(target_os = "macos")]
    let mut capture = crate::capture::Controller::prepare(&cfg.capture).await?;
    let listener = TcpListener::bind((inbound::LOCAL, cfg.port))
        .await
        .context("mixed listener unavailable")?;
    #[cfg(target_os = "linux")]
    let mut capture = crate::capture::Controller::prepare(&cfg.capture).await?;
    let warp_mode = cfg.warp;
    let consent = warp_mode != WarpMode::Off
        && if native {
            consent
        } else {
            warp::enroll::confirm(&state, consent)
        };
    // Load a ready receipt before the first path decision. A fresh runtime
    // must be able to revalidate the last WARP path without racing enrollment.
    // In auto mode a bad receipt is diagnosed by the background worker.
    let cached = if warp_mode != WarpMode::Off {
        warp::enroll::load(&state).unwrap_or_default()
    } else {
        None
    };
    let mut client = Warp::new(cached);
    client.transport = transport;
    let client = Arc::new(client);
    #[cfg(target_os = "macos")]
    let cisco = cisco::start(
        cfg.capture.transparent()
            || overwrite_file.is_some()
            || cfg.nodes.iter().any(|n| n.addr.ip().is_none()),
    )
    .await?;
    let gateway = Arc::new(configured(
        cfg.into(),
        client.clone(),
        overwrite.clone(),
        #[cfg(target_os = "macos")]
        cisco.clone(),
    ));
    let (stop, shutdown) = watch::channel(false);
    let (tx, rx) = mpsc::channel(16);
    let view = View {
        overwrite,
        #[cfg(target_os = "macos")]
        cisco,
        rules: None,
        parent: None,
        gateway,
        mode: Mode::Auto,
        active: None,
        generation: 1,
        serial: 1,
        verified_at: None,
        reason: "starting",
        healthy: 0,
        warp_candidates: 0,
        warp_status: if warp_mode == WarpMode::Off {
            "disabled"
        } else {
            "preparing"
        },
        last_probe: None,
        online: true,
        captured: false,
    };
    let app = Arc::new(App {
        view: RwLock::new(view),
        stats: Counts::default(),
        tickets: Default::default(),
        stop_receipts: Default::default(),
        state,
        file,
        overwrite_file,
        epoch: AtomicU64::new(1),
    });
    if warp_mode == WarpMode::Required {
        // A validated ready receipt needs no registration client or second
        // disk read. Incomplete journals still take the locked enrollment path.
        if !client.ready().await {
            client
                .set(warp::enroll::prepare(&app.state, consent).await?)
                .await;
        }
        client
            .tunnel()
            .await
            .context("required WARP unavailable")
            .map_err(error::or(error::UNAVAILABLE))?;
        app.view.write().unwrap().warp_status = "tunnel_ready";
    }
    // No stale control path when mandatory enrollment or tunnel setup fails.
    let (controller, event_task) = match &mut host {
        Host::CommandLine { stream, .. } => {
            let listen = control::bind(&app.state)?;
            let controller = tokio::spawn(control::listen(listen, app.clone(), tx, stop.clone()));
            (
                Some(controller),
                stream.then(|| tokio::spawn(events(app.clone(), None))),
            )
        }
        Host::Native(native) => {
            native.connect(&app, tx);
            (
                None,
                Some(tokio::spawn(events(
                    app.clone(),
                    Some(native.events.clone()),
                ))),
            )
        }
    };
    let service = tokio::spawn(inbound::serve(listener, app.clone(), shutdown.clone()));
    let background = tokio::spawn(driver::run(app.clone(), rx, consent));
    let mut done = shutdown;
    // Run teardown even on rejected permissions, partial startup or host loss.
    let result: Result<()> = async {
        let term = host.cancelled();
        tokio::pin!(term);
        tokio::select! {
            ready=capture.attach(app.clone(), done.clone())=>ready?,
            _=done.changed()=>return Ok(()),
            result=&mut term=>return result,
        }
        let active = app.current().gateway.cfg.capture.transparent();
        app.view.write().unwrap().captured = active && capture.is_system();
        tokio::select! {
            biased;
            _=done.changed()=>Ok(()),
            result=&mut term=>result,
            result=capture.monitor()=>result,
        }
    }
    .await;
    app.view.write().unwrap().captured = false;
    capture.detach();
    let _ = stop.send(true);
    if let Some(task) = event_task {
        task.abort();
    }
    background.abort();
    if let Some(listener) = controller {
        listener.abort();
    }
    let (_, cleanup) = tokio::join!(service, capture.drain());
    if !native {
        let _ = std::fs::remove_file(app.state.path("control.sock"));
        control::finish(&app, if cleanup.is_err() { &cleanup } else { &result }).await;
    }
    cleanup?;
    result
}

pub async fn doctor(c: &Config) -> Result<()> {
    println!(
        "atomhop {} platform={} arch={} tun=false",
        env!("CARGO_PKG_VERSION"),
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    let open = std::net::TcpListener::bind((inbound::LOCAL, c.port)).is_ok();
    println!(
        "mixed=127.0.0.1:{} available={open} nodes={}",
        c.port,
        c.nodes.len()
    );
    #[cfg(target_os = "macos")]
    crate::capture::doctor(&c.capture).await?;
    #[cfg(target_os = "linux")]
    crate::capture::doctor(&c.capture)?;
    println!(
        "capture={} backend={} {} preflight=ok",
        if c.capture.transparent() {
            "transparent"
        } else {
            "explicit"
        },
        crate::capture::backend(&c.capture),
        crate::capture::FEATURES
    );
    if !open {
        return Err(error::message(error::INSTANCE, "port unavailable"));
    }
    Ok(())
}

#[cfg(test)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires isolated local HTTPS service and synthetic nodes"]
async fn isolated_daemon() {
    ensure_isolated();
    crate::probe::DIAGNOSTIC.store(std::env::var_os("LAB_VERBOSE").is_some(), Relaxed);
    let file = PathBuf::from(std::env::var_os("ATOMHOP_TEST_CONFIG").unwrap());
    let c = Config::read(&file).unwrap();
    let state = State::open(crate::state::default_path().unwrap(), true).unwrap();
    let mut transport = warp::Transport::Auto;
    if std::env::var_os("LAB_MASQUE").is_some() {
        #[cfg(target_os = "linux")]
        let dual = false;
        #[cfg(target_os = "macos")]
        let dual = std::env::var("LAB_DUAL_INGRESS").as_deref() == Ok("1");
        if dual {
            assert_eq!(c.warp, WarpMode::Auto);
            assert_eq!(c.nodes.len(), 2);
            assert!(
                c.nodes
                    .iter()
                    .all(|n| n.addr.host == "127.0.0.1" && (38170..=38171).contains(&n.addr.port))
            );
        } else {
            assert!(
                c.nodes
                    .iter()
                    .all(|n| n.addr.host == "192.0.2.77" && (38170..=38181).contains(&n.addr.port))
            );
            #[cfg(target_os = "linux")]
            assert_eq!(c.warp, WarpMode::Auto);
            #[cfg(target_os = "macos")]
            assert_eq!(c.warp, WarpMode::Required);
        }
        warp::stack::lab::start(&state).await.unwrap();
        transport = if std::env::var_os("LAB_H3").is_some() {
            warp::Transport::H3
        } else {
            warp::Transport::H2
        };
    } else {
        assert_eq!(c.warp, WarpMode::Off);
        assert!(c.nodes.iter().all(|n| n.addr.host == "127.0.0.1"));
    }
    let result = serve(file, state, false, transport, false, false, None).await;
    result.unwrap();
}
#[cfg(test)]
fn ensure_isolated() {
    assert!(std::env::var_os("ATOMHOP_TEST_PIN").is_some());
    #[cfg(target_os = "macos")]
    assert_eq!(std::env::var("ATOMHOP_LOOPBACK_LAB").as_deref(), Ok("1"));
    #[cfg(target_os = "linux")]
    assert_eq!(
        std::fs::read_to_string("/proc/net/dev")
            .unwrap()
            .lines()
            .filter(|l| l.contains(':'))
            .count(),
        1
    );
}
