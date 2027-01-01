//! Linux cgroup v2 capture, loaded only on an explicit configuration request.
use crate::error;
use crate::{
    config::Capture,
    inbound::{self, UdpSessions},
    service::App,
};
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use std::{
    fs::{self, File},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::{fd::OwnedFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::{TcpListener, UdpSocket},
    sync::watch,
    task::JoinHandle,
};
mod bpf;
mod program;

pub fn backend(_: &Capture) -> &'static str {
    "linux-cgroup-v2"
}
pub const FEATURES: &str = "bpf=embedded";
const CG: &str = "/sys/fs/cgroup";
const UDP_SLOTS: usize = 8;
type BoundPorts = std::collections::HashSet<u16>;
struct Ports {
    v6: bool,
    tcp: TcpListener,
    udp: Vec<UdpSocket>,
}
impl Ports {
    async fn allocate(v6: bool, used: &mut BoundPorts) -> Result<Self> {
        let ip = if v6 {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        };
        // Source port + relay port identify the kernel map entry. Never
        // let TCP, UDP, IPv4 and IPv6 share a relay port in this instance.
        let mut attempts = 0;
        let tcp = loop {
            attempts += 1;
            ensure!(attempts <= 128, "insufficient free TCP relay ports");
            let sock = TcpListener::bind((ip, 0)).await?;
            if used.insert(sock.local_addr()?.port()) {
                break sock;
            }
        };
        let mut udp = Vec::new();
        for _ in 0..128 {
            let socket = UdpSocket::bind((ip, 0)).await?;
            if used.insert(socket.local_addr()?.port()) {
                udp.push(socket);
            }
            if udp.len() == UDP_SLOTS {
                break;
            }
        }
        ensure!(udp.len() == UDP_SLOTS, "insufficient free relay ports");
        Ok(Self { v6, tcp, udp })
    }
}

struct Hooks {
    _scope: File,
    maps: Arc<bpf::Maps>,
    links: Vec<OwnedFd>,
}
impl Hooks {
    fn install(c: &Capture, listeners: &[Ports]) -> Result<Self> {
        let (scope, groups) = check(c)?;
        let maps = Arc::new(bpf::Maps::create()?);
        let mut links = vec![];
        for family in listeners {
            let v6 = family.v6;
            let ports = family
                .udp
                .iter()
                .map(|s| Ok(s.local_addr()?.port()))
                .collect::<Result<Vec<_>>>()?;
            let filters = program::Filters {
                uids: &c.uids,
                groups: &groups,
                maps: &maps,
                tcp: family.tcp.local_addr()?.port(),
                udp: &ports,
            };
            let offset = u32::from(v6);
            // All programs start gated off. A failed ioctl cannot leave half
            // an installation live, and closing all link FDs detaches it.
            for (kind, code) in [
                (10 + offset, program::intercept(&filters, v6, false)?),
                (14 + offset, program::intercept(&filters, v6, true)?),
                (19 + offset, program::peer(&maps, v6)?),
                (29 + offset, program::peer(&maps, v6)?),
            ] {
                links.push(bpf::attach(&scope, kind, &code)?);
            }
        }
        Ok(Self {
            _scope: scope,
            maps,
            links,
        })
    }
}
impl Drop for Hooks {
    fn drop(&mut self) {
        let _ = self.maps.enable(false);
        self.links.clear();
    }
}
pub struct Controller {
    hooks: Option<Hooks>,
    listeners: Vec<Ports>,
    workers: Vec<JoinHandle<()>>,
}
impl Controller {
    pub async fn prepare(c: &Capture) -> Result<Self> {
        let mut listeners = vec![];
        let mut hooks = None;
        if c.transparent() {
            doctor(c)?;
            let mut used = BoundPorts::new();
            for v6 in [false, true] {
                listeners.push(
                    tokio::time::timeout(Duration::from_secs(2), Ports::allocate(v6, &mut used))
                        .await
                        .context("bind capture ports")??,
                )
            }
            hooks = Some(Hooks::install(c, &listeners)?);
        }
        Ok(Self {
            hooks,
            listeners,
            workers: vec![],
        })
    }
    pub fn detach(&mut self) {
        drop(self.hooks.take());
    }
    pub fn is_system(&self) -> bool {
        self.hooks.is_some()
    }
    pub async fn monitor(&mut self) -> Result<()> {
        std::future::pending().await
    }
    pub async fn drain(&mut self) -> Result<()> {
        for task in self.workers.drain(..) {
            let _ = task.await;
        }
        Ok(())
    }
    pub async fn attach(&mut self, app: Arc<App>, stop: watch::Receiver<bool>) -> Result<()> {
        let Some(hooks) = &self.hooks else {
            return Ok(());
        };
        for group in self.listeners.drain(..) {
            self.workers.push(tokio::spawn(tcp_loop(
                group.tcp,
                app.clone(),
                hooks.maps.clone(),
                stop.clone(),
            )));
            for socket in group.udp {
                self.workers.push(tokio::spawn(udp_loop(
                    socket,
                    app.clone(),
                    hooks.maps.clone(),
                    stop.clone(),
                )));
            }
        }
        hooks.maps.enable(true)
    }
}

fn check(c: &Capture) -> Result<(File, Vec<u64>)> {
    ensure!(
        cfg!(target_endian = "little"),
        "capture requires little-endian Linux"
    );
    let root = Path::new(CG);
    if !root.join("cgroup.controllers").exists() {
        return Err(error::message(error::UNSUPPORTED, "cgroup v2 required"));
    }
    let scope = PathBuf::from(c.scope.as_deref().unwrap_or(CG))
        .canonicalize()
        .context("capture scope is unavailable")?;
    ensure!(
        scope.starts_with(root) && scope.join("cgroup.procs").is_file(),
        "invalid cgroup scope"
    );
    let mut groups = Vec::new();
    for group in &c.cgroups {
        let p = Path::new(group)
            .canonicalize()
            .context("capture cgroup is unavailable")?;
        ensure!(
            p.starts_with(&scope) && p != root && p.join("cgroup.procs").is_file(),
            "invalid cgroup selector"
        );
        groups.push(fs::metadata(p)?.ino());
    }
    ensure!(
        !c.uids.contains(&unsafe { libc::geteuid() }),
        "capture UID cannot be the daemon UID"
    );
    Ok((File::open(scope)?, groups))
}
pub fn doctor(c: &Capture) -> Result<()> {
    if !c.transparent() {
        return Ok(());
    }
    check(c)?;
    let status = fs::read_to_string("/proc/self/status")?;
    let caps = status
        .lines()
        .find_map(|s| s.strip_prefix("CapEff:"))
        .and_then(|s| u64::from_str_radix(s.trim(), 16).ok())
        .unwrap_or_default();
    if caps & (1 << 12) == 0 || caps & (1 << 39) == 0 && caps & (1 << 21) == 0 {
        return Err(error::message(
            error::PERMISSION,
            "transparent mode needs CAP_NET_ADMIN and CAP_BPF",
        ));
    }
    Ok(())
}

async fn tcp_loop(
    listener: TcpListener,
    app: Arc<App>,
    maps: Arc<bpf::Maps>,
    mut stop: watch::Receiver<bool>,
) {
    let Ok(port) = listener.local_addr().map(|s| s.port()) else {
        return;
    };
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _=stop.changed()=>break,
            _=tasks.join_next(),if !tasks.is_empty()=>{},
            connection=listener.accept()=>{
                let Ok((client,peer))=connection else{tokio::time::sleep(Duration::from_millis(50)).await;continue};
                if tasks.len()>=512{continue}
                if let Ok((target,_uid,_cookie))=maps.lookup(peer,port){
                    let app=app.clone();
                    tasks.spawn(async move{let _=inbound::transparent(client,target.into(),app).await;});
                }
            }
        }
    }
    drop(listener);
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
}
async fn udp_loop(
    server: UdpSocket,
    app: Arc<App>,
    maps: Arc<bpf::Maps>,
    mut stop: watch::Receiver<bool>,
) {
    let Ok(port) = server.local_addr().map(|s| s.port()) else {
        return;
    };
    let mut udp = UdpSessions::new(app, true);
    let mut data = vec![0; 65536];
    loop {
        tokio::select! {
            _=stop.changed()=>break,
            next=server.recv_from(&mut data)=>{
                let Ok((n,peer))=next else{continue};
                if let Ok((target,_uid,cookie))=maps.lookup(peer,port){
                    udp.send(peer,target.into(),cookie,Bytes::copy_from_slice(&data[..n]));
                }
            }
            Some((peer,target,cookie,payload))=udp.replies.recv()=>{
                if maps.lookup(peer,port).is_ok_and(|(addr,_,current)|cookie==current&&crate::target::Target::from(addr)==target){
                    let _=server.send_to(&payload,peer).await;
                }
            }
        }
    }
}
