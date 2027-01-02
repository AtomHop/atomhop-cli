mod anytls;
mod dns;
pub(crate) use dns::ProbeSetup;
mod reality;
mod trojan;
mod udp;
mod vless;
mod vmess;
mod ws;

mod hy2;
use crate::{
    config::{Config, Node, Protocol, WarpMode},
    datagram::Datagram,
    target::Target,
    warp::{enroll::Device, stack::Stack},
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context as Cx, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Mutex, watch},
};

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
pub type BoxIo = Box<dyn Stream>;
struct Abort(tokio::task::JoinHandle<()>);
impl Drop for Abort {
    fn drop(&mut self) {
        self.0.abort()
    }
}
fn bridge<F, Fut>(f: F) -> BoxIo
where
    F: FnOnce(
        tokio::io::ReadHalf<tokio::io::DuplexStream>,
        tokio::io::WriteHalf<tokio::io::DuplexStream>,
    ) -> Fut,
    Fut: std::future::Future<Output = Result<()>> + Send + 'static,
{
    let (front, back) = tokio::io::duplex(64 * 1024);
    let (r, w) = tokio::io::split(back);
    let pump = f(r, w);
    let h = tokio::spawn(async move {
        let _ = pump.await;
    });
    Box::new(Attached {
        io: front,
        _hold: Abort(h),
    })
}
struct Attached<T, H> {
    io: T,
    _hold: H,
}
impl<T: AsyncRead + Unpin, H: Unpin> AsyncRead for Attached<T, H> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Cx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}
impl<T: AsyncWrite + Unpin, H: Unpin> AsyncWrite for Attached<T, H> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Cx<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Cx<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Cx<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Hash)]
pub struct Path {
    pub index: usize,
    pub warp: bool,
}
impl Path {
    pub fn plain(index: usize) -> Self {
        Self { index, warp: false }
    }
    pub fn warp(index: usize) -> Self {
        Self { index, warp: true }
    }
    pub fn ingress(self) -> &'static str {
        if self.warp { "warp" } else { "ordinary" }
    }
    fn slot(self) -> usize {
        2 * self.index + usize::from(self.warp)
    }
}

#[derive(Default)]
struct TunnelSlot {
    epoch: u64,
    // A hint for reattaching on the same network, never a route decision.
    last_quic: Option<(u64, u16)>,
    active: Option<(u64, Arc<Stack>)>,
    retry: Option<(u64, tokio::time::Instant)>,
}

impl TunnelSlot {
    fn cooling(&self, revision: u64) -> bool {
        self.retry
            .is_some_and(|(network, at)| network == revision && tokio::time::Instant::now() < at)
    }
}

pub struct Warp {
    pub transport: crate::warp::Transport,
    device: tokio::sync::RwLock<Option<Arc<Device>>>,
    stack: Mutex<TunnelSlot>,
    revision: watch::Sender<u64>,
}
impl Warp {
    pub fn new(device: Option<Device>) -> Self {
        Self {
            transport: Default::default(),
            device: tokio::sync::RwLock::new(device.map(Arc::new)),
            stack: Mutex::default(),
            revision: watch::Sender::new(0),
        }
    }
    pub async fn ready(&self) -> bool {
        self.device.read().await.is_some()
    }
    pub async fn set(&self, device: Device) {
        *self.device.write().await = Some(Arc::new(device));
    }
    pub fn watch_network(&self) -> watch::Receiver<u64> {
        self.revision.subscribe()
    }
    pub fn reset_network(&self) {
        // Reuse the device identity but never open a new stream on a tunnel
        // established on a previous network. Borrowed streams own their Arc.
        self.revision.send_modify(|n| *n = n.wrapping_add(1));
        if let Ok(mut stack) = self.stack.try_lock() {
            stack.active = None;
            stack.last_quic = None;
            stack.retry = None;
        }
    }
    pub(super) fn tunnel_epoch(&self) -> u64 {
        // A DNS lookup must not queue behind a negotiation just to
        // choose its start delay. An old or closed tunnel is cold.
        let Ok(slot) = self.stack.try_lock() else {
            return 0;
        };
        match &slot.active {
            Some((network, stack)) if *network == *self.revision.borrow() && stack.alive() => {
                slot.epoch
            }
            _ => 0,
        }
    }
    pub async fn diagnose(&self) {
        let active = self.stack.lock().await.active.clone();
        if let Some((_, session)) = active {
            let usable = session.check().await;
            eprintln!(
                "probe stage=masque_recheck alive={} ready={usable}",
                session.alive()
            );
            session.counters();
        }
    }
    pub async fn discard(&self, expected: &Arc<Stack>) {
        let mut current = self.stack.lock().await;
        if current
            .active
            .as_ref()
            .is_some_and(|(_, s)| Arc::ptr_eq(s, expected))
        {
            current.active = None;
        }
    }
    pub async fn tunnel(&self) -> Result<Arc<Stack>> {
        let mut changes = self.watch_network();
        let revision = *changes.borrow();
        let mut stack = self.stack.lock().await;
        ensure!(*changes.borrow() == revision, "network changed");
        if let Some((version, s)) = &stack.active
            && revision == *version
            && s.alive()
        {
            return Ok(s.clone());
        }
        // A queue of lookups behind a failed negotiation shares its
        // failure instead of starting another ten-second attempt per waiter.
        ensure!(!stack.cooling(revision), "WARP tunnel cooling down");
        let device = self
            .device
            .read()
            .await
            .clone()
            .context("WARP identity unavailable")?;
        let hint = stack
            .last_quic
            .filter(|(network, _)| *network == revision)
            .map(|(_, port)| port);
        let s = tokio::select! {
            biased;
            _ = changes.changed() => bail!("network changed"),
            ready = Box::pin(Stack::connect_preferred(&device, self.transport, hint)) => ready,
        };
        ensure!(*changes.borrow() == revision, "network changed");
        let s = match s {
            Ok(stack) => Arc::new(stack),
            Err(e) => {
                stack.last_quic = None;
                stack.retry = Some((
                    revision,
                    tokio::time::Instant::now() + std::time::Duration::from_secs(2),
                ));
                return Err(e);
            }
        };
        stack.retry = None;
        stack.last_quic = (s.transport == "h3").then_some((revision, s.port));
        stack.active = Some((revision, s.clone()));
        stack.epoch = stack.epoch.wrapping_add(1).max(1);
        Ok(s)
    }
}
/// A healthy QUIC connection can carry streams indefinitely. Expiring it on
/// a fixed wall-clock schedule adds a cold handshake to live traffic. Only
/// release it after two minutes without a borrower or an open stream.
struct Cached<T> {
    value: Arc<T>,
    used: std::time::Instant,
}
impl<T> Cached<T> {
    fn get(&mut self) -> Arc<T> {
        self.used = std::time::Instant::now();
        self.value.clone()
    }
    fn idle(&mut self, now: std::time::Instant) -> bool {
        if Arc::strong_count(&self.value) > 1 {
            self.used = now;
            return false;
        }
        now.saturating_duration_since(self.used) >= std::time::Duration::from_secs(120)
    }
}
/// Interleave families. Keep at most four concurrent handshakes, start the
/// next on a hard failure, and cancel all losers before authenticating.
async fn dial<T, F, Fut>(
    addresses: Vec<std::net::SocketAddr>,
    prefer: Option<u8>,
    connect: F,
) -> Result<T>
where
    F: Fn(std::net::SocketAddr) -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    use futures_util::{StreamExt, stream::FuturesUnordered};
    use tokio::time::{Duration, Instant, sleep_until};
    let mut seen = std::collections::HashSet::new();
    let (mut a, mut b): (std::collections::VecDeque<_>, _) = addresses
        .into_iter()
        .filter(|addr| seen.insert(*addr))
        .partition(|addr| addr.is_ipv6() == (prefer == Some(6)));
    let mut jobs = FuturesUnordered::new();
    let mut delay = Instant::now();
    let mut last = None;
    let mut first = true;
    while !a.is_empty() || !b.is_empty() || !jobs.is_empty() {
        tokio::select! {
            biased;
            Some(result)=jobs.next(),if !jobs.is_empty()=>match result{
                Ok(v)=>return Ok(v),
                Err(e)=>{
                    if last.as_ref().is_none_or(|v|crate::probe::failure_label(v)!="node_certificate"){last=Some(e)}
                    delay=Instant::now();
                }
            },
            _=sleep_until(delay),if jobs.len()<4 && (!a.is_empty() || !b.is_empty())=>{
                let addr=a.pop_front().or_else(||b.pop_front()).unwrap();
                jobs.push(connect(addr));
                std::mem::swap(&mut a,&mut b);
                delay=Instant::now()+Duration::from_millis(if first&&prefer.is_some(){300}else{150});
                first=false;
            }
        }
    }
    Err(last.unwrap_or_else(|| anyhow::anyhow!("no address for requested family")))
}
pub struct Gateway {
    pub cfg: Arc<Config>,
    pub warp: Arc<Warp>,
    pub(crate) dns: dns::Resolver,
    any: Vec<anytls::Pool>,
    hy: Vec<Mutex<Option<Cached<hy2::Session>>>>,
}

pub async fn direct(target: &Target) -> Result<BoxIo> {
    let socket = tokio::net::TcpStream::connect(&*target.resolve(None).await?).await?;
    socket.set_nodelay(true)?;
    Ok(Box::new(socket))
}
impl Gateway {
    pub fn new(cfg: Arc<Config>, warp: Arc<Warp>) -> Self {
        let slots = cfg.nodes.len() * 2;
        Self {
            cfg,
            warp,
            dns: Default::default(),
            any: (0..slots).map(|_| Default::default()).collect(),
            hy: (0..slots).map(|_| Mutex::new(None)).collect(),
        }
    }
    async fn entry(&self, n: &Node, via: bool) -> Result<BoxIo> {
        let stack = if via {
            Some(self.warp.tunnel().await?)
        } else {
            None
        };
        let addrs = self.node_addresses(n, stack.as_deref()).await?;
        let result = dial(addrs, n.tuning.prefer, |addr| {
            let stack = stack.clone();
            async move {
                let stream: BoxIo = if let Some(stack) = stack {
                    Box::new(Attached {
                        io: stack.tcp(addr).await?,
                        _hold: stack,
                    })
                } else {
                    let socket = tokio::net::TcpStream::connect(addr).await?;
                    socket.set_nodelay(true)?;
                    Box::new(socket)
                };
                Ok(stream)
            }
        })
        .await
        .context("node TCP unavailable");
        self.dns.record(n, result.is_ok());
        result
    }
    async fn base(
        &self,
        n: &Node,
        via: bool,
        read_direct: Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<BoxIo> {
        let io = self.entry(n, via).await?;
        let raw: BoxIo = if let Some(opts) = n.reality.clone() {
            reality::connect(io, n, opts, read_direct).await?
        } else if n.tls {
            let mut cfg = crate::tls::node_config(n.pin, n.skip_cert_verify);
            cfg.alpn_protocols = n.alpn.clone();
            let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
            Box::new(
                connector
                    .connect(crate::tls::name(&n.sni)?, io)
                    .await
                    .context("node TLS")?,
            )
        } else {
            io
        };
        ws::wrap(raw, n).await
    }
    async fn anytls(&self, path: Path, cold: bool, target: &Target, udp: bool) -> Result<BoxIo> {
        let pool = &self.any[path.slot()];
        let n = &self.cfg.nodes[path.index];
        let policy = n.tuning.idle;
        let reuse = (!cold && !policy.disable_reuse).then_some((pool, policy));
        let session = match reuse.and_then(|(p, _)| p.take()) {
            Some(s) => s,
            None => {
                let io = self.base(n, path.warp, Default::default()).await?;
                anytls::Session::start(io, n, pool).await?
            }
        };
        session.open(target, udp, reuse).await
    }
    async fn request(&self, n: &Node, via: bool, target: &Target, udp: bool) -> Result<BoxIo> {
        let read_direct = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let raw = self.base(n, via, read_direct.clone()).await?;
        match n.kind {
            Protocol::Vless => vless::open(raw, n, target, udp, read_direct).await,
            Protocol::Trojan => trojan::open(raw, n, target, udp).await,
            Protocol::Vmess => vmess::open(raw, n, target, udp).await,
            _ => bail!("unsupported stream"),
        }
    }
    pub fn release_idle(&self) {
        let now = std::time::Instant::now();
        for slot in &self.hy {
            if let Ok(mut guard) = slot.try_lock()
                && guard.as_mut().is_some_and(|session| session.idle(now))
            {
                guard.take();
            }
        }
    }
    async fn hy2(&self, path: Path, cold: bool) -> Result<Arc<hy2::Session>> {
        let n = &self.cfg.nodes[path.index];
        let mut slot = if cold {
            None
        } else {
            Some(self.hy[path.slot()].lock().await)
        };
        if let Some(c) = slot
            .as_mut()
            .and_then(|v| v.as_mut())
            .filter(|s| s.value.reusable())
        {
            return Ok(c.get());
        }
        let stack = if path.warp {
            Some(self.warp.tunnel().await?)
        } else {
            None
        };
        let addresses = self.node_addresses(n, stack.as_deref()).await?;
        let result = dial(addresses, n.tuning.prefer, |remote| {
            let stack = stack.clone();
            async move {
                let pipe = hy2::ports::channel(n, remote, stack)
                    .await
                    .context("node UDP unavailable")?;
                hy2::Session::handshake(n, remote, pipe, path.warp).await
            }
        })
        .await;
        match &result {
            Ok(_) => self.dns.record(n, true),
            Err(e)
                if matches!(
                    e.to_string().as_str(),
                    "node UDP unavailable"
                        | "Hysteria QUIC timeout"
                        | "Hysteria QUIC connection failure"
                ) =>
            {
                self.dns.record(n, false)
            }
            _ => {}
        }
        let session = hy2::Session::authenticate(n, result?, path.warp).await?;
        if let Some(s) = slot.as_mut() {
            **s = Some(Cached {
                value: session.clone(),
                used: std::time::Instant::now(),
            });
        }
        Ok(session)
    }
    fn node(&self, path: Path) -> Result<&Node> {
        ensure!(
            (!path.warp || self.cfg.warp != WarpMode::Off)
                && (path.warp || self.cfg.warp != WarpMode::Required),
            "entry policy mismatch"
        );
        self.cfg.nodes.get(path.index).context("node unavailable")
    }
    pub async fn tcp(&self, path: Path, target: &Target, cold: bool) -> Result<BoxIo> {
        let n = self.node(path)?;
        match n.kind {
            Protocol::Hysteria2 => self.hy2(path, cold).await?.tcp(target).await,
            Protocol::Anytls => self.anytls(path, cold, target, false).await,
            _ => self.request(n, path.warp, target, false).await,
        }
    }
    pub async fn udp(&self, path: Path, target: &Target, cold: bool) -> Result<Datagram> {
        let n = self.node(path)?;
        ensure!(n.udp, "UDP disabled on node");
        match n.kind {
            Protocol::Hysteria2 => self.hy2(path, cold).await?.udp(target),
            _ => {
                let io = if n.kind == Protocol::Anytls {
                    self.anytls(path, cold, target, true).await?
                } else {
                    self.request(n, path.warp, target, true).await?
                };
                let format = if n.kind == Protocol::Trojan {
                    udp::Framing::Trojan
                } else if n.xudp {
                    udp::Framing::Xudp
                } else {
                    udp::Framing::Length
                };
                udp::tunnel(io, target, format)
            }
        }
    }
}

#[cfg(test)]
mod interop;

#[cfg(test)]
mod tunnel_tests {
    use super::*;
    use tokio::time::{Duration, Instant};

    #[tokio::test]
    async fn cold_failure_is_shared_until_deadline_or_network_change() {
        let warp = Warp::new(None);
        let revision = *warp.watch_network().borrow();
        let mut slot = warp.stack.lock().await;
        slot.retry = Some((revision, Instant::now() + Duration::from_secs(10)));
        assert!(slot.cooling(revision));
        assert!(!slot.cooling(revision + 1));
        drop(slot);
        let (a, b) = tokio::join!(warp.tunnel(), warp.tunnel());
        for r in [a, b] {
            assert_eq!(r.err().unwrap().to_string(), "WARP tunnel cooling down");
        }
        warp.reset_network();
        assert_eq!(
            warp.tunnel().await.err().unwrap().to_string(),
            "WARP identity unavailable"
        );
        let mut slot = warp.stack.lock().await;
        slot.retry = Some((revision, Instant::now()));
        assert!(!slot.cooling(revision));
        slot.epoch = 1;
        slot.last_quic = Some((revision + 1, 8443));
        assert_eq!(warp.tunnel_epoch(), 0);
        drop(slot);
        assert_eq!(warp.tunnel_epoch(), 0);
        warp.reset_network();
        let slot = warp.stack.lock().await;
        assert_eq!(slot.epoch, 1);
        assert!(slot.last_quic.is_none());
    }
}
