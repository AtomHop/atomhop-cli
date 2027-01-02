//! Node resolution only. A resolver belongs to exactly one gateway generation.
//! A verified sibling may carry a DoH request, never an application request.
use super::{BoxIo, Gateway, Node, Path, Stack, Target, WarpMode};
use crate::{
    config::{Decision, overwrite::Overwrite},
    warp::resolver::{self, Answer},
};
use anyhow::{Context, Result, bail, ensure};
use futures_util::{
    future::BoxFuture,
    stream::{FuturesUnordered, StreamExt},
};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex, RwLock},
    time::Duration,
};
use tokio::{
    sync::{Mutex as AsyncMutex, Semaphore},
    time::{Instant, sleep, timeout},
};

type Guard = Arc<dyn Fn(&Target) -> bool + Send + Sync>;
type Key = (String, Option<u8>);
type Slot = Arc<AsyncMutex<State>>;
const BUILTIN: [&str; 2] = [
    "https://cloudflare-dns.com/dns-query",
    "https://dns.google/dns-query",
];
tokio::task_local! { static BOOTSTRAP: (); }

#[derive(Default)]
struct State {
    cached: Option<Answer>,
    retry: Option<Instant>,
    failures: u8,
    transport: u8,
}
impl State {
    fn valid(&self) -> Option<&Answer> {
        self.cached.as_ref().filter(|a| Instant::now() < a.until)
    }
    fn retry_later(&mut self) {
        self.retry = Some(Instant::now() + Duration::from_secs(3u64 << self.failures.min(4)));
        self.failures = self.failures.saturating_add(1);
    }
}
pub(crate) struct Resolver {
    cache: Mutex<HashMap<Key, Slot>>,
    active: RwLock<Option<Path>>,
    guard: Guard,
    policy: Arc<Overwrite>,
    limit: Semaphore,
}
impl Default for Resolver {
    fn default() -> Self {
        Self {
            cache: Mutex::default(),
            active: RwLock::default(),
            guard: Arc::new(|_| true),
            policy: Arc::default(),
            limit: Semaphore::new(4),
        }
    }
}

impl Resolver {
    pub(crate) fn configure(&mut self, policy: Arc<Overwrite>, guard: Guard) {
        self.guard = guard;
        self.policy = policy;
    }
    pub(crate) fn set_active(&self, path: Option<Path>) {
        *self.active.write().unwrap() = path
    }
    fn slot(&self, host: &str, family: Option<u8>) -> Slot {
        let mut map = self.cache.lock().unwrap();
        let key = (host.to_owned(), family);
        if let Some(slot) = map.get(&key) {
            return slot.clone();
        }
        if map.len() >= 256 {
            let victim = map
                .iter()
                .filter(|(_, v)| Arc::strong_count(v) == 1)
                .min_by_key(|(_, s)| s.try_lock().ok().and_then(|s| s.valid().map(|a| a.until)))
                .map(|(k, _)| k.clone());
            if let Some(key) = victim {
                map.remove(&key);
            } else {
                return Slot::default();
            }
        }
        map.entry(key).or_default().clone()
    }
    fn allowed(&self, target: &Target) -> bool {
        (self.guard)(target)
            && !matches!(
                self.policy.decide(target, None),
                Some(Decision::Direct | Decision::Reject)
            )
    }
    fn endpoints(&self) -> Vec<http::Uri> {
        if self.policy.dns.is_empty() {
            BUILTIN.iter().map(|s| s.parse().unwrap()).collect()
        } else {
            self.policy.dns.clone()
        }
    }
    pub(super) fn record(&self, n: &Node, ok: bool) {
        if n.addr.ip().is_some() || BOOTSTRAP.try_with(|_| ()).is_ok() {
            return;
        }
        let slot = self.slot(n.addr.host.trim_end_matches('.'), n.family);
        if let Ok(mut state) = slot.try_lock() {
            if ok {
                state.transport = 0
            } else {
                state.transport = state.transport.saturating_add(1);
                if state.transport >= 2 {
                    state.cached = None
                }
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Via {
    Direct,
    Peer(Path),
    Warp,
}
impl Via {
    fn label(self) -> &'static str {
        match self {
            Self::Direct => "direct_dns",
            Self::Peer(_) => "peer_dns",
            Self::Warp => "warp_dns",
        }
    }
}
fn bootstrap(host: &str) -> &'static [&'static str] {
    match host {
        "cloudflare-dns.com" => &[
            "1.1.1.1",
            "2606:4700:4700::1111",
            "1.0.0.1",
            "2606:4700:4700::1001",
        ],
        "dns.google" => &[
            "8.8.8.8",
            "2001:4860:4860::8888",
            "8.8.4.4",
            "2001:4860:4860::8844",
        ],
        _ => &[],
    }
}
fn target(uri: &http::Uri) -> Result<Target> {
    Target::new(
        uri.host().context("DoH host")?.trim_matches(['[', ']']),
        uri.port_u16().unwrap_or(443),
    )
}
fn addrs(ips: &[IpAddr], port: u16) -> Vec<SocketAddr> {
    ips.iter().map(|ip| SocketAddr::new(*ip, port)).collect()
}
impl Gateway {
    fn sibling(&self, n: &Node) -> Option<Path> {
        let path = (*self.dns.active.read().unwrap())?;
        let peer = self.node(path).ok()?;
        (self.cfg.members.contains(&path.index)
            && self
                .cfg
                .members
                .iter()
                .any(|&i| self.cfg.nodes.get(i).is_some_and(|v| v.name == n.name))
            && peer.name != n.name
            && peer.addr.host.trim_end_matches('.') != n.addr.host.trim_end_matches('.'))
        .then_some(path)
    }
    // Break the type and runtime recursion. The sibling may consult its own
    // valid cache and the OS only. Never wait on a busy DNS slot here.
    fn sibling_connect<'a>(&'a self, path: Path, t: &'a Target) -> BoxFuture<'a, Result<BoxIo>> {
        Box::pin(async move { BOOTSTRAP.scope((), self.tcp(path, t, true)).await })
    }
    async fn resolve_at(
        &self,
        n: &Node,
        uri: &http::Uri,
        via: Via,
        stack: Option<&Stack>,
    ) -> Result<Answer> {
        let t = target(uri)?;
        let fixed = bootstrap(&t.host);
        let host = n.addr.host.trim_end_matches('.');
        let owned;
        let io: BoxIo = if let Via::Peer(p) = via {
            ensure!(self.sibling(n) == Some(p), "stale DNS route");
            ensure!(
                t.ip()
                    .map_or_else(|| resolver::fqdn(&t.host), resolver::public)
                    && self.dns.allowed(&t),
                "protected resolver"
            );
            self.sibling_connect(p, &t).await?
        } else {
            let warp = if matches!(via, Via::Warp) {
                ensure!(
                    self.cfg.warp != WarpMode::Off && self.warp.ready().await,
                    "WARP disabled"
                );
                ensure!(
                    t.ip()
                        .map_or_else(|| resolver::fqdn(&t.host), resolver::public)
                        && self.dns.allowed(&t),
                    "protected resolver"
                );
                match stack {
                    Some(s) => Some(s),
                    None => {
                        owned = self.warp.tunnel().await?;
                        Some(&*owned)
                    }
                }
            } else {
                None
            };
            let mut endpoints = if fixed.is_empty() {
                t.resolve(None).await?
            } else {
                fixed
                    .iter()
                    .map(|ip| SocketAddr::new(ip.parse().unwrap(), t.port))
                    .collect()
            };
            if warp.is_some() {
                endpoints.retain(|a| {
                    resolver::public(a.ip())
                        && Target::new(a.ip().to_string(), a.port())
                            .is_ok_and(|dst| self.dns.allowed(&dst))
                });
            }
            super::dial(endpoints, None, |addr| async move {
                let io: BoxIo = match warp {
                    None => Box::new(tokio::net::TcpStream::connect(addr).await?),
                    Some(s) => Box::new(s.tcp(addr).await?),
                };
                Ok(io)
            })
            .await?
        };
        ensure!(self.dns.allowed(&n.addr), "protected domain");
        if let Via::Peer(p) = via {
            ensure!(self.sibling(n) == Some(p), "stale DNS route")
        }
        let mut result = resolver::doh(io, uri, host, n.family).await?;
        result.ips.retain(|a| {
            Target::new(a.to_string(), n.addr.port).is_ok_and(|t| self.dns.allowed(&t))
        });
        ensure!(
            !result.ips.is_empty() && self.dns.allowed(&n.addr),
            "protected DNS response"
        );
        Ok(result)
    }
    async fn fallback(&self, n: &Node, stack: Option<&Stack>) -> Result<Answer> {
        let _permit = self.dns.limit.acquire().await?;
        let via_warp = self.cfg.warp != WarpMode::Off && self.warp.ready().await;
        let mut routes = Vec::new();
        if self.cfg.warp != WarpMode::Required {
            routes.push(Via::Direct)
        }
        if let Some(path) = self.sibling(n) {
            routes.push(Via::Peer(path))
        }
        if via_warp {
            routes.push(Via::Warp)
        }
        let endpoints = self.dns.endpoints();
        let mut jobs = FuturesUnordered::new();
        for (rank, via) in routes.into_iter().enumerate() {
            for (id, uri) in endpoints.iter().enumerate() {
                jobs.push(async move {
                    let delay = if matches!(via, Via::Warp) && stack.is_some() {
                        id * 120
                    } else {
                        rank * 320 + id * 120
                    };
                    if delay > 0 {
                        sleep(Duration::from_millis(delay as u64)).await;
                    }
                    (via, self.resolve_at(n, uri, via, stack).await)
                });
            }
        }
        while let Some((via, r)) = jobs.next().await {
            if let Ok(a) = r {
                if crate::probe::diagnostic_enabled() {
                    eprintln!(
                        "probe stage={} index={} resolved=true",
                        via.label(),
                        n.index
                    );
                }
                return Ok(a);
            }
        }
        bail!("name resolution failed")
    }
    pub(super) async fn node_addresses(
        &self,
        n: &Node,
        stack: Option<&Stack>,
    ) -> Result<Vec<SocketAddr>> {
        let host = n.addr.host.trim_end_matches('.');
        if n.addr.ip().is_some() || !resolver::fqdn(host) || !self.dns.allowed(&n.addr) {
            return n.addr.resolve(n.family).await;
        }
        let slot = self.dns.slot(host, n.family);
        let cached = |s: &State| s.valid().map(|a| addrs(&a.ips, n.addr.port));
        if BOOTSTRAP.try_with(|_| ()).is_ok() {
            if let Some(a) = slot.try_lock().ok().as_deref().and_then(cached) {
                return Ok(a);
            }
            return n.addr.resolve(n.family).await;
        }
        let mut state = slot.lock().await;
        if let Some(a) = cached(&state) {
            if a.iter().all(|addr| {
                Target::new(addr.ip().to_string(), addr.port()).is_ok_and(|t| self.dns.allowed(&t))
            }) {
                return Ok(a);
            }
            state.cached = None;
        }
        // A cold MASQUE negotiation can take longer than the fast direct
        // lookup. The outer probe or application deadline still wins.
        let budget = if self.cfg.warp != WarpMode::Off && self.warp.ready().await {
            Duration::from_millis(5300)
        } else if self.sibling(n).is_some() {
            Duration::from_millis(3200)
        } else {
            Duration::from_millis(1450)
        };
        let mut os = Box::pin(n.addr.resolve(n.family));
        let mut original = match timeout(Duration::from_millis(600), &mut os).await {
            Ok(Ok(a)) => Some(a),
            Ok(Err(_)) => None,
            Err(_) => {
                // The OS lookup may still recover while a public resolver is slow.
                if state.retry.is_some_and(|t| Instant::now() < t) {
                    return os.await;
                }
                let encrypted = timeout(budget, self.fallback(n, stack));
                tokio::pin!(encrypted);
                let result = tokio::select! {
                    r=&mut os=>if let Ok(a)=r{return Ok(a)}else{encrypted.await},
                    r=&mut encrypted=>r
                };
                return remember(&mut state, n, result.ok().and_then(Result::ok), None);
            }
        };
        if state.retry.is_some_and(|t| Instant::now() < t)
            || original.as_ref().is_some_and(|a| {
                state.transport < 2 || a.iter().any(|ip| !resolver::public(ip.ip()))
            })
        {
            return original.context("name resolution failed");
        }
        let result = timeout(budget, self.fallback(n, stack)).await;
        remember(
            &mut state,
            n,
            result.ok().and_then(Result::ok),
            original.take(),
        )
    }
}
fn remember(
    state: &mut State,
    n: &Node,
    a: Option<Answer>,
    original: Option<Vec<SocketAddr>>,
) -> Result<Vec<SocketAddr>> {
    if let Some(answer) = a {
        let mut resolved = addrs(&answer.ips, n.addr.port);
        for address in original.into_iter().flatten() {
            if !resolved.contains(&address) {
                resolved.push(address);
            }
        }
        *state = State {
            cached: Some(answer),
            ..State::default()
        };
        Ok(resolved)
    } else {
        state.retry_later();
        original.context("name resolution failed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::Config, protocol::Warp};
    fn gateway() -> Gateway {
        let cfg = Config::parse(
            br#"proxies:
  - {name: A, type: trojan, server: example.org, port: 8443, password: demo}
  - {name: B, type: trojan, server: peer.example.org, port: 443, password: demo}
  - {name: C, type: trojan, server: example.org, port: 443, password: demo}
atomhop:
  warp: {mode: off}
rules: [ "MATCH,PROXY" ]"#,
        )
        .unwrap();
        Gateway::new(cfg.into(), Arc::new(Warp::new(None)))
    }
    #[test]
    fn replacement_and_protected_names() {
        let mut r = Resolver::default();
        assert_eq!(r.endpoints().len(), 2);
        for e in r.endpoints() {
            assert!(!bootstrap(&target(&e).unwrap().host).is_empty())
        }
        let policy=Overwrite::parse(b"dns:\n  proxy-server-nameserver:\n    - https://private.example.org/resolve\nrules:\n  - DOMAIN-SUFFIX,enterprise.org,DIRECT\n  - DOMAIN,x.org,REJECT").unwrap();
        r.configure(policy.into(), Arc::new(|t| !t.host.ends_with(".vpn.org")));
        assert_eq!(r.endpoints().len(), 1);
        assert_eq!(r.endpoints()[0].host(), Some("private.example.org"));
        for name in ["a.enterprise.org", "proxy.vpn.org", "x.org"] {
            assert!(!r.allowed(&Target::new(name, 443).unwrap()))
        }
        assert!(r.allowed(&Target::new("x.example.org", 443).unwrap()));
    }
    #[test]
    fn verified_peer_membership_and_off() {
        let mut g = gateway();
        let n = g.cfg.nodes[0].clone();
        assert_eq!(g.cfg.warp, WarpMode::Off);
        assert!(g.sibling(&n).is_none());
        for p in [
            Path::plain(0),
            Path::plain(2),
            Path::warp(1),
            Path::plain(7),
        ] {
            g.dns.set_active(Some(p));
            assert!(g.sibling(&n).is_none())
        }
        g.dns.set_active(Some(Path::plain(1)));
        assert_eq!(g.sibling(&n), Some(Path::plain(1)));
        Arc::get_mut(&mut g.cfg).unwrap().members = vec![0];
        assert!(g.sibling(&n).is_none());
        Arc::get_mut(&mut g.cfg).unwrap().members = vec![1];
        assert!(g.sibling(&n).is_none());
    }
    #[tokio::test]
    async fn coalesced_cache_retry_and_expiry() {
        let g = gateway();
        let n = &g.cfg.nodes[0];
        let slot = g.dns.slot(&n.addr.host, None);
        let other = g.dns.slot(&n.addr.host, None);
        assert!(Arc::ptr_eq(&slot, &other));
        assert!(!Arc::ptr_eq(&slot, &g.dns.slot(&n.addr.host, Some(6))));
        assert!(!Arc::ptr_eq(&slot, &gateway().dns.slot(&n.addr.host, None)));
        let mut state = slot.lock().await;
        assert!(other.try_lock().is_err());
        assert!(remember(&mut state, n, None, None).is_err());
        assert!(state.retry.is_some_and(|t| t > Instant::now()));
        let result = Answer {
            ips: vec!["8.8.8.8".parse().unwrap()],
            until: Instant::now() + Duration::from_secs(60),
        };
        remember(&mut state, n, Some(result), None).unwrap();
        assert!(state.retry.is_none());
        drop(state);
        let found = g.node_addresses(&g.cfg.nodes[2], None).await.unwrap();
        assert_eq!(found[0].to_string(), "8.8.8.8:443");
        g.dns.record(n, false);
        assert!(slot.lock().await.valid().is_some());
        g.dns.record(n, false);
        assert!(slot.lock().await.valid().is_none());
        for i in 0..500 {
            g.dns.slot(&format!("host-{i}.example.org"), None);
        }
        assert_eq!(g.dns.cache.lock().unwrap().len(), 256);
    }
    #[tokio::test]
    async fn verified_peer_carries_only_resolver_target() -> Result<()> {
        use rustls::pki_types::PrivatePkcs8KeyDer;
        use sha2::{Digest, Sha256};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let cert =
            rcgen::CertificateParams::new(vec!["peer.example.org".into()])?.self_signed(&key)?;
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
            rustls::ServerConfig::builder_with_provider(crate::tls::provider())
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
                )?,
        ));
        let mut g = gateway();
        let peer = &mut Arc::get_mut(&mut g.cfg).unwrap().nodes[1];
        peer.addr = Target::new("127.0.0.1", listener.local_addr()?.port())?;
        peer.pin = Some(Sha256::digest(cert.der()).into());
        let target = Target::new("dns.google", 443)?;
        let mut request = target.encode(false);
        request.extend(b"\r\n");
        let server = tokio::spawn(async move {
            let mut conn = acceptor
                .accept(listener.accept().await.unwrap().0)
                .await
                .unwrap();
            let mut header = [0; 59];
            conn.read_exact(&mut header).await.unwrap();
            assert_eq!(&header[56..], b"\r\n\x01");
            let mut dst = vec![0; request.len()];
            conn.read_exact(&mut dst).await.unwrap();
            assert_eq!(dst, request);
            conn.write_all(b"ok").await.unwrap();
            conn.flush().await.unwrap();
        });
        g.dns.set_active(Some(Path::plain(1)));
        let path = g.sibling(&g.cfg.nodes[0]).unwrap();
        let mut tunnel =
            timeout(Duration::from_secs(2), g.sibling_connect(path, &target)).await??;
        let mut reply = [0; 2];
        tunnel.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"ok");
        server.await?;
        g.dns.set_active(None);
        assert!(g.sibling(&g.cfg.nodes[0]).is_none());
        Ok(())
    }
    #[tokio::test]
    async fn preferred_family_and_second_address() {
        let mut attempted = std::sync::Mutex::new(Vec::new());
        let a = vec![
            "127.0.0.1:3001",
            "127.0.0.1:3001",
            "[::1]:3002",
            "127.0.0.2:3003",
        ]
        .into_iter()
        .map(|s| s.parse().unwrap())
        .collect();
        let result = super::super::dial(a, Some(6), |dst| {
            let attempted = &attempted;
            async move {
                attempted.lock().unwrap().push(dst.port());
                ensure!(dst.port() == 3003, "connection refused");
                Ok(dst.port())
            }
        })
        .await
        .unwrap();
        assert_eq!(result, 3003);
        assert_eq!(*attempted.get_mut().unwrap(), [3002, 3001, 3003]);
    }
    #[tokio::test]
    #[ignore = "Opt-in public resolver availability check using example.org, without a WARP identity"]
    async fn public_off() {
        let g = gateway();
        crate::probe::DIAGNOSTIC.store(true, std::sync::atomic::Ordering::Relaxed);
        timeout(
            Duration::from_millis(1450),
            g.fallback(&g.cfg.nodes[0], None),
        )
        .await
        .unwrap()
        .unwrap();
    }
}
