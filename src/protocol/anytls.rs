//! AnyTLS v2 session management. Each gateway has a separate pool per
//! (node, ingress). Streams are independently bounded and never replayed.
use super::{BoxIo, bridge};
use crate::config::tuning::Idle;
use crate::{config::Node, target::Target};
use anyhow::{Result, bail, ensure};
use bytes::Bytes;
use rand::Rng;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc,
};

const INITIAL: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";
#[derive(Clone)]
struct Scheme {
    steps: Vec<Vec<Option<(usize, usize)>>>,
    digest: String,
}
impl Scheme {
    fn parse(b: &[u8]) -> Option<Self> {
        if b.len() > 4096 {
            return None;
        }
        let mut text = std::str::from_utf8(b).ok()?.lines();
        let count = text.next()?.strip_prefix("stop=")?.parse::<usize>().ok()?;
        if !(1..=32).contains(&count) {
            return None;
        }
        let mut steps = vec![vec![]; count];
        for row in text {
            let (i, values) = row.split_once('=')?;
            let list = steps.get_mut(i.parse::<usize>().ok()?)?;
            for v in values.split(',') {
                if list.len() >= 16 {
                    return None;
                }
                if v == "c" {
                    list.push(None);
                    continue;
                }
                let (l, h) = v.split_once('-')?;
                let (l, h) = (l.parse::<usize>().ok()?, h.parse::<usize>().ok()?);
                if l > h || h > 8192 {
                    return None;
                }
                list.push(Some((l, h)));
            }
        }
        Some(Self {
            steps,
            digest: format!("{:x}", md5::Md5::digest(b)),
        })
    }
    fn sizes(&self, seq: usize) -> Vec<Option<usize>> {
        self.steps
            .get(seq)
            .into_iter()
            .flatten()
            .map(|item| item.map(|(a, b)| rand::thread_rng().gen_range(a..=b)))
            .collect()
    }
    async fn write(
        &self,
        tx: &mut (impl AsyncWrite + Unpin),
        seq: usize,
        data: &[u8],
    ) -> Result<()> {
        let mut remaining = data;
        for step in self.sizes(seq) {
            let Some(len) = step else {
                if remaining.is_empty() {
                    break;
                } else {
                    continue;
                }
            };
            let n = len.min(remaining.len());
            let mut b = remaining[..n].to_vec();
            remaining = &remaining[n..];
            if len >= n + 7 {
                frame(&mut b, 0, 0, &vec![0; len - n - 7]);
            }
            if !b.is_empty() {
                tx.write_all(&b).await?;
            }
        }
        if !remaining.is_empty() {
            tx.write_all(remaining).await?;
        }
        tx.flush().await?;
        Ok(())
    }
}
fn frame(out: &mut Vec<u8>, cmd: u8, id: u32, data: &[u8]) {
    out.push(cmd);
    out.extend(id.to_be_bytes());
    out.extend((data.len() as u16).to_be_bytes());
    out.extend(data);
}
type Sessions = Arc<Mutex<HashMap<u32, mpsc::Sender<Bytes>>>>;
pub struct Pool {
    sessions: Arc<Mutex<Free>>,
    scheme: Arc<RwLock<Scheme>>,
}
impl Default for Pool {
    fn default() -> Self {
        Self {
            sessions: Default::default(),
            scheme: Arc::new(RwLock::new(Scheme::parse(INITIAL.as_bytes()).unwrap())),
        }
    }
}
#[derive(Default)]
struct Free {
    idle: Vec<(Instant, Arc<Session>)>,
    running: bool,
}
impl Free {
    fn expire(&mut self, policy: Idle, now: Instant) {
        self.idle.retain(|(_, s)| s.alive());
        let keep = self.idle.len().saturating_sub(policy.minimum);
        let timeout = Duration::from_secs(policy.timeout);
        let expired = self
            .idle
            .iter()
            .take(keep)
            .take_while(|(t, _)| now.saturating_duration_since(*t) >= timeout)
            .count();
        self.idle.drain(..expired);
        for (t, _) in &mut self.idle {
            if now.saturating_duration_since(*t) >= timeout {
                *t = now
            }
        }
    }
}
impl Pool {
    pub fn take(&self) -> Option<Arc<Session>> {
        let mut free = self.sessions.lock().unwrap();
        while let Some((_, s)) = free.idle.pop() {
            if s.alive() {
                return Some(s);
            }
        }
        None
    }
}
struct Return {
    pool: std::sync::Weak<Mutex<Free>>,
    policy: Idle,
}
impl Return {
    fn recycle(self, s: Arc<Session>) {
        let Some(pool) = self.pool.upgrade() else {
            return;
        };
        let mut free = pool.lock().unwrap();
        if free.idle.len() == 128 {
            free.idle.remove(0);
        }
        free.idle.push((Instant::now(), s));
        if free.running {
            return;
        }
        free.running = true;
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(self.policy.check)).await;
                let Some(pool) = self.pool.upgrade() else {
                    return;
                };
                let mut free = pool.lock().unwrap();
                free.expire(self.policy, Instant::now());
                if free.idle.is_empty() {
                    free.running = false;
                    return;
                }
            }
        });
    }
}
pub struct Session {
    _hold: tokio::sync::oneshot::Sender<()>,
    alive: Arc<AtomicBool>,
    peers: Sessions,
    next: AtomicU32,
    out: mpsc::Sender<Vec<u8>>,
}
impl Session {
    pub async fn start(mut io: BoxIo, node: &Node, pool: &Pool) -> Result<Arc<Self>> {
        let scheme = pool.scheme.read().unwrap().clone();
        let padding = scheme.sizes(0).first().copied().flatten().unwrap_or(0);
        let mut auth = Sha256::digest(node.password.as_bytes()).to_vec();
        auth.extend((padding as u16).to_be_bytes());
        auth.resize(auth.len() + padding, 0);
        io.write_all(&auth).await?;
        io.flush().await?;
        let settings = format!(
            "v=2\nclient=atomhop/{}\npadding-md5={}",
            env!("CARGO_PKG_VERSION"),
            scheme.digest
        );
        let (out, mut outgoing) = mpsc::channel::<Vec<u8>>(128);
        let peers = Sessions::default();
        let active = Arc::new(AtomicBool::new(true));
        let (hold, stop) = tokio::sync::oneshot::channel();
        let s = Arc::new(Self {
            _hold: hold,
            alive: active.clone(),
            peers: peers.clone(),
            next: AtomicU32::new(1),
            out: out.clone(),
        });
        let update = pool.scheme.clone();
        let (mut read, mut write) = tokio::io::split(io);
        tokio::spawn(async move {
            let sender = async {
                let mut seq = 1usize;
                while let Some(mut data) = outgoing.recv().await {
                    if seq == 1 {
                        let mut head = vec![];
                        frame(&mut head, 4, 0, settings.as_bytes());
                        head.append(&mut data);
                        data = head;
                    }
                    scheme.write(&mut write, seq, &data).await?;
                    seq = seq.saturating_add(1);
                }
                Ok::<_, anyhow::Error>(())
            };
            let reader = async {
                loop {
                    let cmd = read.read_u8().await?;
                    let id = read.read_u32().await?;
                    let mut data = vec![0u8; read.read_u16().await? as usize];
                    read.read_exact(&mut data).await?;
                    match cmd {
                        0 | 9 | 10 => {}
                        2 => {
                            let tx = peers.lock().unwrap().get(&id).cloned();
                            if let Some(tx) = tx
                                && tx.try_send(Bytes::from(data)).is_err()
                            {
                                peers.lock().unwrap().remove(&id);
                                let mut fin = vec![];
                                frame(&mut fin, 3, id, &[]);
                                out.send(fin).await?;
                            }
                        }
                        3 => {
                            peers.lock().unwrap().remove(&id);
                        }
                        5 => bail!("AnyTLS alert"),
                        6 => {
                            if let Some(s) = Scheme::parse(&data) {
                                *update.write().unwrap() = s;
                            }
                        }
                        7 => {
                            if !data.is_empty() {
                                peers.lock().unwrap().remove(&id);
                            }
                        }
                        8 => {
                            let mut pong = vec![];
                            frame(&mut pong, 9, id, &[]);
                            out.send(pong).await?;
                        }
                        _ => bail!("invalid AnyTLS frame"),
                    }
                }
                #[allow(unreachable_code)]
                Ok::<_, anyhow::Error>(())
            };
            tokio::select! {_=sender=>{},_=reader=>{},_=stop=>{}}
            active.store(false, Ordering::Release);
            peers.lock().unwrap().clear();
        });
        Ok(s)
    }
    pub fn alive(&self) -> bool {
        self.alive.load(Ordering::Acquire) && self.next.load(Ordering::Relaxed) < u32::MAX - 1
    }
    pub async fn open(
        self: &Arc<Self>,
        target: &Target,
        udp: bool,
        reuse: Option<(&Pool, Idle)>,
    ) -> Result<BoxIo> {
        ensure!(self.alive(), "AnyTLS session closed");
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        let mut cmd = Vec::new();
        frame(&mut cmd, 1, id, &[]);
        let mut addr = target.encode(false);
        if udp {
            let mut uot = Target {
                host: "sp.v2.udp-over-tcp.arpa".into(),
                port: 0,
            }
            .encode(false);
            uot.push(1);
            uot.append(&mut addr);
            addr = uot;
        }
        frame(&mut cmd, 2, id, &addr);
        let (tx, mut rx) = mpsc::channel::<Bytes>(64);
        let permit = self.out.reserve().await?;
        {
            let mut slots = self.peers.lock().unwrap();
            ensure!(slots.len() < 128, "AnyTLS stream limit");
            slots.insert(id, tx);
        }
        permit.send(cmd);
        let session = self.clone();
        let close = Close {
            session: session.clone(),
            id,
            reuse: reuse.map(|(pool, policy)| Return {
                pool: Arc::downgrade(&pool.sessions),
                policy,
            }),
        };
        Ok(bridge(move |mut input, mut output| async move {
            let up = async {
                let mut b = vec![0; 16384];
                loop {
                    let n = input.read(&mut b).await?;
                    if n == 0 {
                        break;
                    }
                    let mut data = Vec::with_capacity(7 + n);
                    frame(&mut data, 2, id, &b[..n]);
                    session.out.send(data).await?;
                }
                Ok::<_, anyhow::Error>(())
            };
            let down = async {
                while let Some(data) = rx.recv().await {
                    output.write_all(&data).await?
                }
                output.shutdown().await?;
                Ok::<_, anyhow::Error>(())
            };
            let _close = close;
            tokio::select! {r=up=>r,r=down=>r}
        }))
    }
}
struct Close {
    reuse: Option<Return>,
    session: Arc<Session>,
    id: u32,
}
impl Drop for Close {
    fn drop(&mut self) {
        if self
            .session
            .peers
            .lock()
            .unwrap()
            .remove(&self.id)
            .is_some()
        {
            let mut b = Vec::new();
            frame(&mut b, 3, self.id, &[]);
            if self.session.out.try_send(b).is_err() {
                return;
            }
        }
        if self.session.alive()
            && let Some(reuse) = self.reuse.take()
        {
            reuse.recycle(self.session.clone())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn idle_keeps_newest_only_and_prunes_closed() {
        let now = Instant::now();
        let old = now - Duration::from_secs(40);
        let dummy = || {
            Arc::new(Session {
                _hold: tokio::sync::oneshot::channel().0,
                alive: Arc::new(AtomicBool::new(true)),
                peers: Default::default(),
                next: AtomicU32::new(1),
                out: mpsc::channel(1).0,
            })
        };
        let recent = dummy();
        let mut pool = Free {
            idle: vec![(old, dummy()), (old, recent.clone())],
            running: false,
        };
        let policy = Idle {
            minimum: 1,
            ..Default::default()
        };
        pool.expire(policy, now);
        assert_eq!(pool.idle.len(), 1);
        assert!(Arc::ptr_eq(&pool.idle[0].1, &recent));
        recent.alive.store(false, Ordering::Release);
        pool.expire(policy, now);
        assert!(pool.idle.is_empty());
    }
    #[test]
    fn padding_limits() {
        assert!(Scheme::parse(b"stop=1000\n1=0-0").is_none());
        assert!(Scheme::parse(b"stop=1\n0=0-65535").is_none());
        let scheme = Scheme::parse(INITIAL.as_bytes()).unwrap();
        assert_eq!(scheme.sizes(0), [Some(30)]);
        assert!(scheme.sizes(8).is_empty());
    }
}
