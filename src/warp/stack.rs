//! One socket owner per authenticated tunnel. Nothing here creates a host
//! interface, changes a route, or accepts unsolicited inbound connections.
use super::{
    enroll::Device,
    masque::{PortRace, Session},
};
use crate::datagram::{Datagram, Peer};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use smoltcp::{
    iface::{Config, Interface, SocketHandle, SocketSet},
    phy::{self, DeviceCapabilities, Medium},
    socket::{tcp, udp},
    time::Instant,
    wire::{HardwareAddress, IpCidr, IpEndpoint},
};
use std::{
    collections::VecDeque,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    task::{Context as Waker, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf},
    sync::{mpsc, oneshot},
};

#[cfg(test)]
pub(crate) mod lab;

enum Link {
    Quic(Session),
    Tcp(super::h2::H2),
}
impl Link {
    fn send(&self, data: &[u8]) -> Result<()> {
        match self {
            Self::Quic(q) => q.send(data),
            Self::Tcp(h) => h.send(data),
        }
    }
    async fn receive(&mut self) -> Result<Bytes> {
        match self {
            Self::Quic(q) => q.receive().await,
            Self::Tcp(h) => h.receive().await,
        }
    }
}
const MTU: usize = 1280;
const MAX_FLOWS: usize = 384;
struct InterfaceIo {
    mtu: usize,
    input: VecDeque<Bytes>,
    output: VecDeque<Vec<u8>>,
}
struct Rx(Bytes);
struct Tx<'a>(&'a mut VecDeque<Vec<u8>>);
impl phy::Device for InterfaceIo {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;
    fn capabilities(&self) -> DeviceCapabilities {
        let mut cap = DeviceCapabilities::default();
        cap.medium = Medium::Ip;
        cap.max_transmission_unit = self.mtu;
        cap
    }
    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        Some((Rx(self.input.pop_front()?), Tx(&mut self.output)))
    }
    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        (self.output.len() < 256).then_some(Tx(&mut self.output))
    }
}
impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}
impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0; len];
        let r = f(&mut packet);
        self.0.push_back(packet);
        r
    }
}

enum Open {
    Tcp(SocketAddr, oneshot::Sender<DuplexStream>),
    Udp(SocketAddr, oneshot::Sender<Datagram>),
}
#[derive(Default)]
struct Counters {
    out: std::sync::atomic::AtomicU64,
    input: std::sync::atomic::AtomicU64,
    max_input: std::sync::atomic::AtomicUsize,
}
pub struct Stack {
    stats: std::sync::Arc<Counters>,
    pub transport: &'static str,
    pub port: u16,
    commands: mpsc::Sender<Open>,
}
// A CONNECT response alone does not prove the IP path. Keep both
// candidates in flight until one completes its independent data check.
// An immediate failure also releases the fallback before its timer.
async fn race_ready<T>(
    primary: impl Future<Output = Result<T>>,
    backup: impl Future<Output = Result<T>>,
    delay: impl Future<Output = ()>,
) -> Result<T> {
    tokio::pin!(primary, backup);
    tokio::select! {
        biased;
        first = &mut primary => return match first {
            Ok(value) => Ok(value),
            Err(_) => backup.await,
        },
        _ = delay => {}
    }
    tokio::select! {
        first = &mut primary => match first {
            Ok(value) => Ok(value),
            Err(_) => backup.await,
        },
        other = &mut backup => match other {
            Ok(value) => Ok(value),
            Err(_) => primary.await,
        }
    }
}

impl Stack {
    pub async fn connect(d: &Device, transport: super::Transport) -> Result<Self> {
        Self::connect_preferred(d, transport, None).await
    }

    pub(crate) async fn connect_preferred(
        d: &Device,
        transport: super::Transport,
        preferred: Option<u16>,
    ) -> Result<Self> {
        use super::Transport::*;
        use std::sync::atomic::{AtomicBool, Ordering};

        let race = PortRace::default();
        let data_failure = AtomicBool::new(false);
        let check = |link| async {
            let result = Self::attach(d, link).await;
            if result.is_err() {
                data_failure.store(true, Ordering::Relaxed);
            }
            result
        };
        let quic = race.connect(d, preferred, |session| check(Link::Quic(session)));
        let tcp = async { check(Link::Tcp(super::h2::H2::connect(d).await?)).await };
        let connect = async {
            match transport {
                H3 => quic.await,
                H2 => tcp.await,
                Auto => race_ready(quic, tcp, race.wait(1)).await,
            }
        };
        let outcome = tokio::time::timeout(Duration::from_secs(10), connect).await;
        // A later silent handshake must not hide an observed data-path
        // failure. Never discard a subsequent verified winner.
        match outcome {
            Ok(Ok(stack)) => Ok(stack),
            _ if data_failure.load(Ordering::Relaxed) => {
                bail!("WARP transport connected, data path unavailable")
            }
            other => other.context("WARP tunnel timeout")?,
        }
    }
    async fn attach(d: &Device, session: Link) -> Result<Self> {
        let stack = Self::spawn(d, session)?;
        let ready = stack.check().await;
        if crate::probe::diagnostic_enabled() {
            eprintln!(
                "probe stage=masque_ip transport={} port={} ready={ready}",
                stack.transport, stack.port
            );
        }
        ensure!(ready, "WARP transport connected, data path unavailable");
        Ok(stack)
    }
    pub async fn check(&self) -> bool {
        #[cfg(test)]
        if lab::ENDPOINT.get().is_some() {
            return matches!(
                tokio::time::timeout(
                    Duration::from_secs(2),
                    self.tcp(SocketAddr::from(([192, 0, 2, 77], 38179)))
                )
                .await,
                Ok(Ok(_))
            );
        }
        let tcp = async {
            let _conn = self.tcp(SocketAddr::from(([1, 1, 1, 1], 443))).await?;
            Ok::<(), anyhow::Error>(())
        };
        let udp = super::dns(self);
        tokio::pin!(tcp, udp);
        tokio::time::timeout(Duration::from_millis(2400), async {
            tokio::select! {
                r=&mut tcp=>r.is_ok()||udp.await.is_ok(),
                r=&mut udp=>r.is_ok()||tcp.await.is_ok(),
            }
        })
        .await
        .unwrap_or(false)
    }
    fn spawn(d: &Device, mut session: Link) -> Result<Self> {
        let (transport, port) = match &session {
            Link::Quic(q) => ("h3", q.conn.remote_address().port()),
            Link::Tcp(_) => ("h2", 443),
        };
        use std::sync::atomic::Ordering::Relaxed;
        let stats = std::sync::Arc::new(Counters::default());
        let counters = stats.clone();
        let mut iface = Net::new(d)?;
        let (commands, mut incoming) = mpsc::channel(64);
        tokio::spawn(async move {
            let start = std::time::Instant::now();
            loop {
                let now = Instant::from_millis(start.elapsed().as_millis() as i64);
                iface.nic.poll(now, &mut iface.io, &mut iface.sockets);
                while let Some(packet) = iface.io.output.pop_front() {
                    counters.out.fetch_add(1, Relaxed);
                    if session.send(&packet).is_err() {
                        return;
                    }
                }
                let delay = iface
                    .nic
                    .poll_delay(now, &iface.sockets)
                    .map(|v| Duration::from_millis(v.total_millis()))
                    .unwrap_or(Duration::from_secs(10));
                tokio::select! {
                    open=incoming.recv()=>match open{
                        Some(open)=>{let _=iface.open(open);}
                        None=>return,
                    },
                    next=session.receive()=>match next{
                        Ok(data)=>{
                            counters.input.fetch_add(1,Relaxed);
                            counters.max_input.fetch_max(data.len(),Relaxed);
                            iface.io.input.push_back(data)
                        },
                        Err(_)=>return,
                    },
                    _=std::future::poll_fn(|cx|iface.transfer(cx))=>{},
                    _=tokio::time::sleep(delay)=>{}
                }
            }
        });
        Ok(Self {
            commands,
            stats,
            port,
            transport,
        })
    }
    pub fn counters(&self) {
        use std::sync::atomic::Ordering::Relaxed;
        eprintln!(
            "masque packets_out={} packets_in={} biggest_in={}",
            self.stats.out.load(Relaxed),
            self.stats.input.load(Relaxed),
            self.stats.max_input.load(Relaxed)
        );
    }
    pub fn alive(&self) -> bool {
        !self.commands.is_closed()
    }
    pub async fn closed(&self) {
        self.commands.closed().await;
    }
    pub async fn tcp(&self, addr: SocketAddr) -> Result<DuplexStream> {
        #[cfg(all(test, target_os = "macos"))]
        let addr = lab::fixture_endpoint(addr);
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Open::Tcp(addr, tx))
            .await
            .map_err(|_| anyhow::anyhow!("WARP tunnel closed"))?;
        rx.await.context("WARP TCP connection failed")
    }
    pub async fn udp(&self, addr: SocketAddr) -> Result<Datagram> {
        let (tx, rx) = oneshot::channel();
        self.commands
            .send(Open::Udp(addr, tx))
            .await
            .map_err(|_| anyhow::anyhow!("WARP tunnel closed"))?;
        rx.await.context("WARP UDP endpoint unavailable")
    }
}

struct Slot {
    handle: SocketHandle,
    port: u16,
    flow: Flow,
}
enum Flow {
    Tcp {
        opening: Option<oneshot::Sender<DuplexStream>>,
        app: Option<DuplexStream>,
        eof: bool,
    },
    Udp {
        peer: Peer,
        remote: IpEndpoint,
    },
}
struct Net {
    io: InterfaceIo,
    nic: Interface,
    sockets: SocketSet<'static>,
    flows: Vec<Slot>,
    ipv4: Ipv4Addr,
    ipv6: Option<Ipv6Addr>,
    port: u16,
}
impl Net {
    fn new(device: &Device) -> Result<Self> {
        Self::with_addresses(device.ipv4, device.ipv6, MTU)
    }
    fn with_addresses(ipv4: Ipv4Addr, ipv6: Option<Ipv6Addr>, mtu: usize) -> Result<Self> {
        let mut io = InterfaceIo {
            mtu,
            input: VecDeque::new(),
            output: VecDeque::new(),
        };
        let mut conf = Config::new(HardwareAddress::Ip);
        conf.random_seed = rand::random();
        let mut nic = Interface::new(conf, &mut io, Instant::from_millis(0));
        nic.update_ip_addrs(|addrs| {
            addrs.push(IpCidr::new(ipv4.into(), 32)).unwrap();
            if let Some(ip) = ipv6 {
                addrs.push(IpCidr::new(ip.into(), 128)).unwrap();
            }
        });
        nic.routes_mut()
            .add_default_ipv4_route(ipv4)
            .map_err(|_| anyhow::anyhow!("no IPv4 route slot"))?;
        if let Some(ip) = ipv6 {
            nic.routes_mut()
                .add_default_ipv6_route(ip)
                .map_err(|_| anyhow::anyhow!("no IPv6 route slot"))?;
        }
        Ok(Self {
            io,
            nic,
            sockets: SocketSet::new(vec![]),
            flows: vec![],
            ipv4,
            ipv6,
            port: 32768 + rand::random::<u16>() % 32000,
        })
    }
    fn open(&mut self, open: Open) -> Result<()> {
        ensure!(self.flows.len() < MAX_FLOWS, "WARP flow limit");
        let remote = match &open {
            Open::Tcp(a, _) | Open::Udp(a, _) => *a,
        };
        let source = if remote.is_ipv4() {
            IpAddr::V4(self.ipv4)
        } else if let Some(ip) = self.ipv6 {
            IpAddr::V6(ip)
        } else {
            bail!("no WARP IPv6 address")
        };
        loop {
            self.port = self.port.wrapping_add(1).max(32768);
            if !self.flows.iter().any(|s| s.port == self.port) {
                break;
            }
        }
        let local = SocketAddr::new(source, self.port);
        let (handle, flow) = match open {
            Open::Tcp(addr, tx) => {
                let buf = || tcp::SocketBuffer::new(vec![0; 96 * 1024]);
                let mut socket = tcp::Socket::new(buf(), buf());
                socket.set_nagle_enabled(false);
                socket.set_timeout(Some(smoltcp::time::Duration::from_secs(30)));
                socket.set_keep_alive(Some(smoltcp::time::Duration::from_secs(15)));
                socket
                    .connect(self.nic.context(), addr, local)
                    .map_err(|_| anyhow::anyhow!("WARP TCP connect failed"))?;
                (
                    self.sockets.add(socket),
                    Flow::Tcp {
                        opening: Some(tx),
                        app: None,
                        eof: false,
                    },
                )
            }
            Open::Udp(addr, tx) => {
                let buf = || {
                    udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0; 64 * MTU])
                };
                let mut socket = udp::Socket::new(buf(), buf());
                socket
                    .bind(local)
                    .map_err(|_| anyhow::anyhow!("WARP UDP bind failed"))?;
                let (pipe, peer) = Datagram::pair(local);
                if tx.send(pipe).is_err() {
                    return Ok(());
                }
                (
                    self.sockets.add(socket),
                    Flow::Udp {
                        peer,
                        remote: addr.into(),
                    },
                )
            }
        };
        self.flows.push(Slot {
            handle,
            port: self.port,
            flow,
        });
        Ok(())
    }
    fn transfer(&mut self, cx: &mut Waker<'_>) -> Poll<()> {
        let mut moved = false;
        self.flows.retain_mut(|slot| {
            let retain = match &mut slot.flow {
                Flow::Tcp { opening, app, eof } => {
                    let s = self.sockets.get_mut::<tcp::Socket>(slot.handle);
                    if let Some(pending) = opening.as_ref() {
                        if pending.is_closed() {
                            s.abort()
                        } else if s.may_send() {
                            let (front, back) = tokio::io::duplex(64 * 1024);
                            if opening.take().unwrap().send(front).is_ok() {
                                *app = Some(back)
                            } else {
                                s.abort()
                            }
                            moved = true;
                        }
                    }
                    if let Some(bridge) = app {
                        if s.can_recv() {
                            let _ =
                                s.recv(|data| match Pin::new(&mut *bridge).poll_write(cx, data) {
                                    Poll::Ready(Ok(n)) => {
                                        moved |= n > 0;
                                        (n, ())
                                    }
                                    Poll::Ready(Err(_)) => {
                                        moved = true;
                                        (data.len(), ())
                                    }
                                    Poll::Pending => (0, ()),
                                });
                        } else if !s.may_recv()
                            && !*eof
                            && Pin::new(&mut *bridge).poll_shutdown(cx).is_ready()
                        {
                            *eof = true;
                            moved = true;
                        }
                        if s.can_send() {
                            let mut close = false;
                            let _ = s.send(|data| {
                                let mut b = ReadBuf::new(data);
                                if let Poll::Ready(done) =
                                    Pin::new(&mut *bridge).poll_read(cx, &mut b)
                                {
                                    close = done.is_err() || b.filled().is_empty();
                                    moved = true;
                                }
                                (b.filled().len(), ())
                            });
                            if close {
                                s.close()
                            }
                        }
                    }
                    s.is_active()
                }
                Flow::Udp { peer, remote } => {
                    let s = self.sockets.get_mut::<udp::Socket>(slot.handle);
                    while let Ok((buf, meta)) = s.recv() {
                        if meta.endpoint == *remote {
                            let _ = peer.tx.try_send(Bytes::copy_from_slice(buf));
                        }
                        moved = true;
                    }
                    while s.can_send() {
                        match peer.rx.poll_recv(cx) {
                            Poll::Ready(Some(data)) => {
                                let head =
                                    if remote.addr.version() == smoltcp::wire::IpVersion::Ipv4 {
                                        28
                                    } else {
                                        48
                                    };
                                if data.len() <= MTU - head {
                                    let _ = s.send_slice(&data, *remote);
                                }
                                moved = true;
                            }
                            _ => break,
                        }
                    }
                    !peer.tx.is_closed() && !peer.rx.is_closed()
                }
            };
            if !retain {
                self.sockets.remove(slot.handle);
                moved = true;
            }
            retain
        });
        if moved {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

#[cfg(test)]
mod race_tests {
    use super::race_ready;
    use anyhow::{Result, bail};
    use std::{future::pending, time::Duration};
    use tokio::time::{sleep, timeout};

    async fn failed() -> Result<u8> {
        bail!("no validated data path")
    }

    #[tokio::test]
    async fn primary_head_start_and_immediate_failure() {
        let delay = Duration::from_secs(30);
        let primary = race_ready(
            async { Ok(1) },
            async { panic!("unexpected fallback") },
            sleep(delay),
        );
        assert_eq!(primary.await.unwrap(), 1);
        let fast = race_ready(failed(), async { Ok(2) }, sleep(delay));
        assert_eq!(
            timeout(Duration::from_millis(250), fast)
                .await
                .unwrap()
                .unwrap(),
            2
        );
    }

    #[tokio::test]
    async fn slow_or_unusable_handshake_does_not_block_data_proof() {
        let short = Duration::from_millis(5);
        let second = race_ready(pending(), async { Ok(2) }, sleep(short));
        assert_eq!(
            timeout(Duration::from_secs(1), second)
                .await
                .unwrap()
                .unwrap(),
            2
        );
        let first = race_ready(
            async {
                tokio::time::sleep(Duration::from_millis(20)).await;
                Ok(1)
            },
            failed(),
            sleep(short),
        );
        assert_eq!(first.await.unwrap(), 1);
        assert!(race_ready(failed(), failed(), sleep(short)).await.is_err());
    }
}
