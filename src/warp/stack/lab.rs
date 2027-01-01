//! In-process test peer. This file is excluded from the application.
//! The only permitted backends are the isolated reference listeners on
//! loopback. The simulated IP paths never use the host routing table.
//! The client exercises its HTTP/2 capsule or HTTP/3 datagram and userspace IP paths.
use super::*;
use crate::{state::State, warp::h2 as capsules};
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::{
    collections::HashMap,
    sync::{Arc, OnceLock},
};
use tokio::net::{TcpListener, TcpStream};

pub(in crate::warp) static ENDPOINT: OnceLock<SocketAddr> = OnceLock::new();
const VIRTUAL: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 77);
#[cfg(target_os = "linux")]
const BACKEND: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
#[cfg(target_os = "macos")]
const BACKEND: Ipv4Addr = Ipv4Addr::LOCALHOST;
const HY: u16 = 38174;

#[cfg(target_os = "macos")]
pub(super) fn fixture_endpoint(addr: SocketAddr) -> SocketAddr {
    if ENDPOINT.get().is_some()
        && std::env::var("LAB_DUAL_INGRESS").as_deref() == Ok("1")
        && addr.ip() == Ipv4Addr::LOCALHOST
        && (38170..=38171).contains(&addr.port())
    {
        // Virtual IP only. The simulated peer sends these streams to the
        // two loopback listeners that label the tunnel side of each node.
        return SocketAddr::from((VIRTUAL, addr.port() + 5));
    }
    addr
}

pub(crate) async fn start(state: &State) -> Result<()> {
    #[cfg(target_os = "macos")]
    ensure!(
        std::env::var("ATOMHOP_LOOPBACK_LAB").as_deref() == Ok("1"),
        "explicit local fixture required"
    );
    #[cfg(target_os = "linux")]
    ensure!(
        std::fs::read_to_string("/proc/net/dev")?
            .lines()
            .filter(|s| s.contains(':'))
            .count()
            == 1,
        "loopback namespace required"
    );
    let pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let params = rcgen::CertificateParams::new(vec!["fixture.test".to_owned()])?;
    let cert = params.self_signed(&pair)?;
    let key = PrivatePkcs8KeyDer::from(pair.serialize_der());
    let mut config = rustls::ServerConfig::builder_with_provider(crate::tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key.into())?;
    crate::warp::enroll::lab_receipt(state, pair.public_key_der())?;
    if std::env::var_os("LAB_H3").is_some() {
        return start_quic(config).await;
    }
    config.alpn_protocols = vec![b"h2".to_vec()];
    let accept = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    ENDPOINT
        .set(listener.local_addr()?)
        .map_err(|_| anyhow::anyhow!("duplicate test endpoint"))?;
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let accept = accept.clone();
            tokio::spawn(async move {
                if let Err(e) = handle(accept, tcp).await
                    && crate::probe::diagnostic_enabled()
                {
                    eprintln!("fixture session ended: {e}");
                }
            });
        }
    });
    Ok(())
}

async fn start_quic(mut tls: rustls::ServerConfig) -> Result<()> {
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut tr = quinn::TransportConfig::default();
    tr.initial_mtu(1380)
        .datagram_receive_buffer_size(Some(1024 * 1024));
    config.transport_config(Arc::new(tr));
    let ep = quinn::Endpoint::server(config, SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    ENDPOINT
        .set(ep.local_addr()?)
        .map_err(|_| anyhow::anyhow!("duplicate test endpoint"))?;
    tokio::spawn(async move {
        while let Some(incoming) = ep.accept().await {
            tokio::spawn(async move {
                if let Ok(c) = incoming.await
                    && let Err(e) = serve_quic(c).await
                    && crate::probe::diagnostic_enabled()
                {
                    eprintln!("test HTTP/3 ended: {e}");
                }
            });
        }
    });
    Ok(())
}
async fn serve_quic(c: quinn::Connection) -> Result<()> {
    let mut driver = h3::server::builder()
        .enable_extended_connect(true)
        .enable_datagram(true)
        .build::<_, Bytes>(h3_quinn::Connection::new(c.clone()))
        .await?;
    let (req, mut res) = driver
        .accept()
        .await?
        .context("missing test H3 request")?
        .resolve_request()
        .await?;
    ensure!(
        req.method() == http::Method::CONNECT
            && req.headers()["capsule-protocol"] == "?1"
            && req.extensions().get::<h3::ext::Protocol>()
                == Some(&h3::ext::Protocol::CF_CONNECT_IP),
        "unexpected H3 request"
    );
    ensure!(
        res.id().into_inner() == 0,
        "unexpected extra control stream"
    );
    res.send_response(http::Response::new(())).await?;
    let (to_stack, incoming) = mpsc::channel(512);
    let (to_link, mut outgoing) = mpsc::channel::<Bytes>(512);
    let read = async {
        loop {
            let packet = c.read_datagram().await?;
            ensure!(packet.starts_with(&[0, 0]), "unexpected datagram context");
            to_stack.send(packet.slice(2..)).await?;
        }
        #[allow(unreachable_code)]
        Ok::<_, anyhow::Error>(())
    };
    let write = async {
        while let Some(packet) = outgoing.recv().await {
            let mut data = vec![0, 0];
            data.extend_from_slice(&packet);
            c.send_datagram(data.into())?;
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        _=driver.accept()=>Ok(()),
        _=res.recv_data()=>Ok(()),
        r=read=>r,
        r=write=>r,
        r=mirror(incoming,to_link)=>r,
    }
}

async fn handle(accept: tokio_rustls::TlsAcceptor, tcp: TcpStream) -> Result<()> {
    tcp.set_nodelay(true)?;
    let tls = accept.accept(tcp).await?;
    let mut h2 = h2::server::handshake::<_>(tls).await?;
    let (req, mut reply) = h2.accept().await.context("missing CONNECT request")??;
    ensure!(
        req.method() == http::Method::CONNECT
            && req.headers()["cf-connect-proto"] == "cf-connect-ip"
            && req.headers()["capsule-protocol"] == "?1",
        "unexpected capsule contract"
    );
    let tx = reply.send_response(http::Response::new(()), false)?;
    let (to_stack, incoming) = mpsc::channel(512);
    let (to_link, outgoing) = mpsc::channel(512);
    tokio::select! {
        _=h2.accept()=>Ok(()),
        r=capsules::read(req.into_body(),to_stack)=>r,
        r=capsules::write(tx,outgoing)=>r,
        r=mirror(incoming,to_link)=>r,
    }
}

fn listen(net: &mut Net, port: u16) -> Result<SocketHandle> {
    let buf = || tcp::SocketBuffer::new(vec![0; 96 * 1024]);
    let mut socket = tcp::Socket::new(buf(), buf());
    socket.set_nagle_enabled(false);
    socket.set_timeout(Some(smoltcp::time::Duration::from_secs(25)));
    socket
        .listen((VIRTUAL, port))
        .map_err(|_| anyhow::anyhow!("test TCP listen"))?;
    Ok(net.sockets.add(socket))
}

async fn mirror(mut incoming: mpsc::Receiver<Bytes>, tx: mpsc::Sender<Bytes>) -> Result<()> {
    // An IPv4 fragment's payload, excluding its 20-byte header, must be
    // an integral multiple of eight bytes except for the final fragment.
    let mtu =
        if std::env::var_os("LAB_IP_FRAGMENT").is_some() || std::env::var_os("LAB_H3").is_some() {
            1276
        } else {
            1500
        };
    let mut net = Net::with_addresses(VIRTUAL, None, mtu)?;
    let mut listeners = Vec::new();
    for port in 38170..=38181 {
        if port != HY {
            listeners.push((port, listen(&mut net, port)?));
        }
    }
    let buf = || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 128], vec![0; 128 * 1500]);
    let mut datagrams = udp::Socket::new(buf(), buf());
    datagrams
        .bind((VIRTUAL, HY))
        .map_err(|_| anyhow::anyhow!("test UDP bind"))?;
    let udp_id = net.sockets.add(datagrams);
    let (arrived, mut replies) = mpsc::channel::<(IpEndpoint, Bytes)>(256);
    let mut mappings = HashMap::new();
    let start = std::time::Instant::now();
    let mut tasks = tokio::task::JoinSet::new();
    loop {
        let now = Instant::from_millis(start.elapsed().as_millis() as i64);
        net.nic.poll(now, &mut net.io, &mut net.sockets);
        while let Some(packet) = net.io.output.pop_front() {
            tx.send(packet.into()).await?;
        }
        for (port, handle) in &mut listeners {
            if net.sockets.get::<tcp::Socket>(*handle).is_listening() {
                continue;
            }
            ensure!(net.flows.len() < MAX_FLOWS, "test TCP limit");
            let (open, ready) = oneshot::channel::<DuplexStream>();
            net.flows.push(Slot {
                handle: *handle,
                port: *port,
                flow: Flow::Tcp {
                    opening: Some(open),
                    app: None,
                    eof: false,
                },
            });
            let destination = (BACKEND, *port);
            tasks.spawn(async move {
                if let Ok(mut local) = ready.await
                    && let Ok(mut peer) = TcpStream::connect(destination).await
                {
                    let _ = peer.set_nodelay(true);
                    let _ = tokio::io::copy_bidirectional(&mut local, &mut peer).await;
                }
            });
            *handle = listen(&mut net, *port)?;
        }
        let udp = net.sockets.get_mut::<udp::Socket>(udp_id);
        while let Ok((bytes, meta)) = udp.recv() {
            let source = meta.endpoint;
            if let std::collections::hash_map::Entry::Vacant(slot) = mappings.entry(source) {
                let socket = Datagram::direct(SocketAddr::from((BACKEND, HY))).await?;
                slot.insert(socket.tx);
                let mut rx = socket.rx;
                let arrived = arrived.clone();
                tasks.spawn(async move {
                    while let Some(packet) = rx.recv().await {
                        if arrived.send((source, packet)).await.is_err() {
                            break;
                        }
                    }
                });
            }
            let _ = mappings[&source].try_send(Bytes::copy_from_slice(bytes));
        }
        let delay = net
            .nic
            .poll_delay(now, &net.sockets)
            .map(|d| Duration::from_millis(d.total_millis()))
            .unwrap_or(Duration::from_secs(3));
        tokio::select! {
            packet=incoming.recv()=>net.io.input.push_back(packet.context("test transport ended")?),
            Some((source,reply))=replies.recv()=>{
                let udp=net.sockets.get_mut::<udp::Socket>(udp_id);
                let _=udp.send_slice(&reply,source);
            }
            _=std::future::poll_fn(|cx|net.transfer(cx))=>{},
            _=tasks.join_next(),if !tasks.is_empty()=>{},
            _=tokio::time::sleep(delay)=>{}
        }
    }
}
