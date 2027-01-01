//! Loopback HTTP CONNECT, SOCKS5 CONNECT and UDP ASSOCIATE.
//! Keep protocol parsing bounded and never log raw requests.
use crate::{
    probe,
    protocol::{BoxIo, Path},
    service::{App, Route},
    target::Target,
};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpSocket, TcpStream, UdpSocket},
    sync::{Semaphore, mpsc, watch},
    time::{Instant, timeout},
};

#[cfg(target_os = "macos")]
mod hello;
const SOCKS_OK: [u8; 10] = [5, 0, 0, 1, 127, 0, 0, 1, 0, 0];
pub const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;
const SETUP: Duration = Duration::from_secs(12);
enum Request {
    Connect(Target, bool),
    Associate(u16),
}

async fn parse(client: &mut BufReader<TcpStream>) -> Result<Request> {
    let first = client.read_u8().await?;
    if first == 5 {
        let n = client.read_u8().await?;
        let mut choices = [0; 255];
        let offered = &mut choices[..usize::from(n)];
        client.read_exact(offered).await?;
        if !offered.contains(&0) {
            client.write_all(&[5, 255]).await?;
            bail!("no SOCKS auth method")
        }
        client.write_all(&[5, 0]).await?;
        let mut head = [0; 3];
        client.read_exact(&mut head).await?;
        ensure!(head[0] == 5 && head[2] == 0, "invalid SOCKS request");
        match head[1] {
            1 => Ok(Request::Connect(Target::read_socks(client).await?, true)),
            3 => {
                let ip = match client.read_u8().await? {
                    1 => IpAddr::from(Ipv4Addr::from(client.read_u32().await?)),
                    4 => IpAddr::from(std::net::Ipv6Addr::from(client.read_u128().await?)),
                    _ => bail!("SOCKS UDP source must be local"),
                };
                ensure!(
                    ip.is_unspecified() || ip == client.get_ref().peer_addr()?.ip(),
                    "untrusted UDP client address"
                );
                Ok(Request::Associate(client.read_u16().await?))
            }
            _ => {
                client.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                bail!("SOCKS command unsupported")
            }
        }
    } else {
        // Keep any pipelined TLS bytes in the same reader until the relay
        // takes over. Limit bytes *before* waiting for the next line break.
        let mut h = Vec::with_capacity(256);
        h.push(first);
        let mut header = client.take(16384 - 1);
        while !h.ends_with(b"\r\n\r\n") {
            ensure!(
                header.read_until(b'\n', &mut h).await? > 0,
                "HTTP header truncated or too long"
            );
        }
        let request = std::str::from_utf8(&h).context("HTTP header encoding")?;
        let mut words = request
            .lines()
            .next()
            .context("missing HTTP request")?
            .split_whitespace();
        if words.next() != Some("CONNECT") {
            client.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await?;
            bail!("only HTTP CONNECT is supported")
        }
        let dst = words.next().context("missing HTTP destination")?.parse()?;
        ensure!(
            matches!(words.next(), Some("HTTP/1.0" | "HTTP/1.1")) && words.next().is_none(),
            "invalid HTTP request"
        );
        Ok(Request::Connect(dst, false))
    }
}

async fn accept(client: TcpStream, app: Arc<App>) -> Result<()> {
    let peer = client.peer_addr()?;
    ensure!(peer.ip().is_loopback(), "loopback required");
    client.set_nodelay(true)?;
    let ticket = app.take_ticket(peer);
    let mut client = BufReader::with_capacity(2048, client);
    match timeout(SETUP, parse(&mut client)).await?? {
        Request::Associate(port) => {
            ensure!(ticket.is_none(), "invalid verification protocol");
            associate(client, port, app).await
        }
        Request::Connect(target, socks) => {
            #[cfg(target_os = "macos")]
            if socks && ticket.is_none() && hello::eligible(&target) && app.provider_listener() {
                return hello::connect(client, app, target).await;
            }
            let verification = ticket.is_some();
            let app = if verification { app } else { app.effective() };
            let route = match app.route(&target, ticket) {
                Ok(r) => r,
                Err(e) => {
                    if socks {
                        client.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    } else {
                        client.write_all(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await?;
                    }
                    return Err(e);
                }
            };
            let result = timeout(SETUP, route.tcp(&target)).await;
            let remote = match result {
                Ok(Ok(conn)) => conn,
                _ => {
                    if socks {
                        client.write_all(&[5, 2, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                    } else {
                        client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await?;
                    }
                    bail!("connection failed")
                }
            };
            if socks {
                client.write_all(&SOCKS_OK).await?;
            } else {
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
            }
            if client.buffer().is_empty() {
                relay(
                    client.into_inner(),
                    remote,
                    route,
                    &app,
                    verification,
                    false,
                )
                .await
            } else {
                relay(client, remote, route, &app, verification, false).await
            }
        }
    }
}

pub(crate) async fn relay(
    mut client: impl AsyncRead + AsyncWrite + Unpin,
    mut remote: BoxIo,
    route: Route,
    app: &App,
    probe: bool,
    transparent: bool,
) -> Result<()> {
    if !probe {
        app.opened(&route, false, transparent);
    }
    let mut observed = app.observe(&route, probe, transparent, &mut remote);
    tokio::io::copy_bidirectional_with_sizes(&mut client, &mut observed, 16 * 1024, 32 * 1024)
        .await?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub async fn transparent(client: TcpStream, target: Target, app: Arc<App>) -> Result<()> {
    let route = app.route(&target, None)?;
    let remote = timeout(SETUP, route.tcp(&target)).await??;
    relay(client, remote, route, &app, false, true).await
}

struct Association {
    last: Instant,
    send: mpsc::Sender<Bytes>,
}

pub struct UdpSessions {
    app: Arc<App>,
    sessions: HashMap<(SocketAddr, Target, u64, u64, bool), Association>,
    responses: mpsc::Sender<(SocketAddr, Target, u64, Bytes)>,
    pub replies: mpsc::Receiver<(SocketAddr, Target, u64, Bytes)>,
    transparent: bool,
}
impl UdpSessions {
    pub fn new(app: Arc<App>, transparent: bool) -> Self {
        let (responses, replies) = mpsc::channel(128);
        Self {
            app,
            sessions: HashMap::new(),
            responses,
            replies,
            transparent,
        }
    }
    pub fn send(&mut self, source: SocketAddr, target: Target, cookie: u64, data: Bytes) {
        let app = self.app.effective();
        let Ok(route) = app.route(&target, None) else {
            return;
        };
        let key = (
            source,
            target.clone(),
            cookie,
            route.serial,
            route.proxied(),
        );
        let now = Instant::now();
        let alive = |s: &Association| {
            !s.send.is_closed() && now.duration_since(s.last) < Duration::from_secs(90)
        };
        if let Some(s) = self.sessions.get_mut(&key)
            && alive(s)
        {
            s.last = now;
            let _ = s.send.try_send(data);
            return;
        }
        // Established flows should pay for one hash lookup, not a scan of
        // every client and destination on each datagram.
        self.sessions.retain(|_, s| alive(s));
        if self.sessions.len() >= 128 {
            // A burst of independent DNS queries must not block all new
            // destinations for the entire idle timeout.
            if let Some(old) = self
                .sessions
                .iter()
                .min_by_key(|(_, session)| session.last)
                .map(|(k, _)| k.clone())
            {
                self.sessions.remove(&old);
            }
        }
        let (send, mut incoming) = mpsc::channel::<Bytes>(32);
        let _ = send.try_send(data);
        self.sessions.insert(
            key,
            Association {
                last: Instant::now(),
                send,
            },
        );
        let responses = self.responses.clone();
        let transparent = self.transparent;
        tokio::spawn(async move {
            let Ok(Ok(mut pipe)) = timeout(SETUP, route.udp(&target)).await else {
                return;
            };
            app.opened(&route, true, transparent);
            let mut last_tx = None;
            loop {
                tokio::select! {
                    msg=incoming.recv()=>if let Some(data)=msg{
                        let n=data.len();
                        if pipe.tx.send(data).await.is_err(){break}
                        app.transferred(&route,false,n);
                        last_tx=Some(Instant::now());
                    }else{break},
                    reply=pipe.rx.recv()=>if let Some(data)=reply{
                        if last_tx.take().is_some_and(|sent|sent.elapsed()<Duration::from_secs(15)){app.activity(&route,transparent);}
                        let n=data.len();
                        if responses.send((source,target.clone(),cookie,data)).await.is_err(){break}
                        app.transferred(&route,true,n);
                    }else{break},
                    _=responses.closed()=>break,
                    _=tokio::time::sleep(Duration::from_secs(90))=>break,
                }
            }
        });
    }
}
async fn associate(mut tcp: BufReader<TcpStream>, port: u16, app: Arc<App>) -> Result<()> {
    let server = UdpSocket::bind((LOCAL, 0)).await?;
    let mut head = vec![5, 0, 0];
    head.extend(Target::from(server.local_addr()?).encode(false));
    tcp.write_all(&head).await?;
    let source = tcp.get_ref().peer_addr()?.ip();
    let mut bound = port;
    let mut packet = vec![0u8; 65536];
    let mut sessions = UdpSessions::new(app, false);
    loop {
        tokio::select! {
            msg=server.recv_from(&mut packet)=>{
                let (n,peer)=msg?;
                if n<4||packet[..3]!=[0,0,0]||peer.ip()!=source||bound!=0&&peer.port()!=bound{continue}
                let mut rest=&packet[3..n];
                let Ok(t)=Target::read_socks(&mut rest).await else{continue};
                bound=peer.port();
                sessions.send(peer,t,0,Bytes::copy_from_slice(rest));
            }
            Some((peer,target,_,data))=sessions.replies.recv()=>{
                let mut buf=vec![0,0,0];buf.extend(target.encode(false));buf.extend_from_slice(&data);
                if buf.len()<=65507{let _=server.send_to(&buf,peer).await;}
            }
            _=tcp.read_u8()=>break,
        }
    }
    Ok(())
}

pub async fn serve(listener: TcpListener, app: Arc<App>, mut shutdown: watch::Receiver<bool>) {
    let mut tasks = tokio::task::JoinSet::new();
    let permits = Arc::new(Semaphore::new(512));
    loop {
        tokio::select! {
            _=shutdown.changed()=>break,
            _=tasks.join_next(),if !tasks.is_empty()=>{},
            conn=listener.accept()=>match conn{
                Ok((tcp,_))=>{
                    let Ok(permit)=permits.clone().try_acquire_owned()else{continue};
                    let app=app.clone();
                    tasks.spawn(async move{let _permit=permit;let _=accept(tcp,app).await;});
                }
                Err(_)=>tokio::time::sleep(Duration::from_millis(100)).await,
            }
        }
    }
    drop(listener);
    let _ = timeout(Duration::from_secs(5), async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
}

/// A reservation is indexed by the kernel-assigned source port, never by a
/// header that an untrusted local proxy client could send. Drop cancels it.
struct Reservation<'a>(&'a App, SocketAddr);
impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        self.0.take_ticket(self.1);
    }
}
pub async fn verify(
    app: &App,
    gateway: Arc<crate::protocol::Gateway>,
    path: Path,
    site: usize,
) -> Result<()> {
    let socket = TcpSocket::new_v4()?;
    socket.bind(SocketAddr::from((LOCAL, 0)))?;
    let peer = socket.local_addr()?;
    let port = gateway.cfg.port;
    let target = Target::new(probe::HOSTS[site], 443)?;
    let receipt = app.reserve(peer, gateway, path, target.clone());
    let _cancel = Reservation(app, peer);
    let mut io = socket.connect(SocketAddr::from((LOCAL, port))).await?;
    io.set_nodelay(true)?;
    io.write_all(&[5, 1, 0]).await?;
    let mut ack = [0; 2];
    io.read_exact(&mut ack).await?;
    ensure!(ack == [5, 0], "verification negotiation rejected");
    let mut request = vec![5, 1, 0];
    request.extend(target.encode(false));
    io.write_all(&request).await?;
    let mut header = [0; 10];
    io.read_exact(&mut header).await?;
    ensure!(
        header[..2] == [5, 0] && receipt.await? == path,
        "selector verification mismatch"
    );
    probe::https(Box::new(io), probe::HOSTS[site]).await
}
