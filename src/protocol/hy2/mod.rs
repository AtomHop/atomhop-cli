mod fragment;
pub(super) mod ports;
mod rate;
mod socket;
use super::{Attached, BoxIo};
use crate::{config::Node, datagram::Datagram, target::Target, tls};
use anyhow::{Context, Result, ensure};
use bytes::{Bytes, BytesMut};
use quinn::{Connection, Endpoint, EndpointConfig, VarInt};
use quinn_proto::coding::Codec;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt},
    sync::mpsc,
};

type Routes = Arc<Mutex<HashMap<u32, mpsc::Sender<Bytes>>>>;
// Quinn encodes the local TLS alert as a QUIC transport error. Keep the
// alert category, never the error text (which can include the peer name).
fn certificate_alert(code: quinn_proto::TransportErrorCode) -> bool {
    use rustls::AlertDescription as Alert;
    [
        Alert::BadCertificate,
        Alert::UnsupportedCertificate,
        Alert::CertificateRevoked,
        Alert::CertificateExpired,
        Alert::CertificateUnknown,
        Alert::UnknownCA,
    ]
    .into_iter()
    .any(|alert| code == quinn_proto::TransportErrorCode::crypto(alert.into()))
}

pub(super) struct Handshake {
    ep: Endpoint,
    conn: Connection,
    started: Instant,
    rate: Arc<rate::Rate>,
}
pub struct Session {
    udp_mtu: usize,
    conn: Connection,
    routes: Routes,
    udp_enabled: bool,
    _ep: Endpoint,
    _tasks: Guard,
}
#[derive(Default)]
struct Guard(Vec<tokio::task::JoinHandle<()>>);
impl Drop for Guard {
    fn drop(&mut self) {
        for handle in &self.0 {
            handle.abort()
        }
    }
}

async fn read_length<S: AsyncRead + Unpin>(reader: &mut S) -> Result<usize> {
    let first = reader.read_u8().await?;
    let size = 1usize << (first >> 6);
    let mut num = u64::from(first & 63);
    for _ in 1..size {
        num = num << 8 | reader.read_u8().await? as u64;
    }
    ensure!(num <= 16384, "invalid Hysteria response size");
    Ok(num as usize)
}

impl Session {
    pub(super) async fn handshake(
        n: &Node,
        remote: SocketAddr,
        pipe: Datagram,
        warp: bool,
    ) -> Result<Handshake> {
        let started = Instant::now();
        let progress = |stage: &str| {
            if crate::probe::diagnostic_enabled() {
                eprintln!(
                    "probe stage={stage} index={} warp={} elapsed_ms={}",
                    n.index,
                    warp,
                    started.elapsed().as_millis()
                );
            }
        };
        let crypto = tls::config(n.pin.map(tls::Pin::Certificate));
        let mut tr = quinn::TransportConfig::default();
        // 1200 + 8 (Salamander) + 8 (UDP) + 40 (IPv6) fits the
        // 1280-byte link. A peer may send a 1280-byte Initial before
        // processing the advertised transport parameters.
        let mtu = if warp { 1200 } else { 1340 };
        let rate = Arc::new(rate::Rate::default());
        tr.congestion_controller_factory(rate.clone());
        tr.keep_alive_interval(Some(Duration::from_secs(10)))
            .max_idle_timeout(Some(Duration::from_secs(35).try_into()?))
            .initial_mtu(mtu)
            .mtu_discovery_config(None)
            .datagram_receive_buffer_size(Some(2 * 1024 * 1024));
        let client = tls::quic_config(crypto, tr)?;
        let mut socket = socket::Socket::new(pipe, remote, n.salamander.clone());
        socket.rate = rate.clone();
        let mut settings = EndpointConfig::default();
        if warp {
            settings.max_udp_payload_size(1360)?;
        }
        let ep = Endpoint::new_with_abstract_socket(
            settings,
            None,
            Arc::new(socket),
            Arc::new(quinn::TokioRuntime),
        )?;
        let conn = ep
            .connect_with(client, remote, &n.sni)?
            .await
            .map_err(|e| {
                anyhow::anyhow!(
                    "Hysteria QUIC {}",
                    match e {
                        quinn::ConnectionError::TransportError(ref err)
                            if certificate_alert(err.code) =>
                            "node certificate",
                        quinn::ConnectionError::TransportError(_) => "transport failure",
                        quinn::ConnectionError::TimedOut => "timeout",
                        _ => "connection failure",
                    }
                )
            })?;
        progress("hy2_quic");
        Ok(Handshake {
            ep,
            conn,
            started,
            rate,
        })
    }
    pub(super) async fn authenticate(n: &Node, hs: Handshake, warp: bool) -> Result<Arc<Self>> {
        let Handshake {
            ep,
            conn,
            started,
            rate,
        } = hs;
        let progress = |stage: &str| {
            if crate::probe::diagnostic_enabled() {
                eprintln!(
                    "probe stage={stage} index={} warp={} elapsed_ms={}",
                    n.index,
                    warp,
                    started.elapsed().as_millis()
                );
            }
        };

        // Hysteria uses raw QUIC datagrams, not RFC 9297 HTTP/3 datagrams.
        // Advertising both lets an HTTP/3 server consume our UDP frames.
        let (mut driver, mut sender) = h3::client::builder()
            .enable_datagram(false)
            .build::<_, _, Bytes>(h3_quinn::Connection::new(conn.clone()))
            .await
            .context("Hysteria HTTP/3")?;
        let mut guard = Guard::default();
        guard.0.push(tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        }));
        let req = http::Request::post("https://hysteria/auth")
            .header("hysteria-auth", &n.password)
            .header("hysteria-cc-rx", n.tuning.down.to_string())
            .header(
                "hysteria-padding",
                "x".repeat(64 + rand::random::<u8>() as usize),
            )
            .body(())?;
        let mut auth = sender
            .send_request(req)
            .await
            .context("Hysteria send auth")?;
        auth.finish().await?;
        progress("hy2_wait_auth");
        let reply = auth
            .recv_response()
            .await
            .context("Hysteria auth response")?;
        ensure!(
            reply.status().as_u16() == 233,
            "Hysteria authentication rejected"
        );
        rate.negotiate(
            n.tuning.up,
            reply
                .headers()
                .get("hysteria-cc-rx")
                .and_then(|v| v.to_str().ok()),
        );
        progress("hy2_ready");
        let udp_enabled = reply
            .headers()
            .get("hysteria-udp")
            .is_some_and(|v| v == "true");
        let routes = Routes::default();
        let peers = routes.clone();
        let reader = conn.clone();
        guard.0.push(tokio::spawn(async move {
            let mut joiner = fragment::Joiner::default();
            while let Ok(frame) = reader.read_datagram().await {
                if let Some((id, data)) = joiner.push(frame)
                    && let Some(tx) = peers.lock().unwrap().get(&id)
                {
                    let _ = tx.try_send(data);
                }
            }
            peers.lock().unwrap().clear();
            drop((sender, auth));
        }));
        Ok(Arc::new(Self {
            conn,
            routes,
            udp_enabled,
            udp_mtu: n.tuning.udp_mtu as usize,
            _ep: ep,
            _tasks: guard,
        }))
    }
    pub fn reusable(&self) -> bool {
        self.conn.close_reason().is_none()
    }
    pub async fn tcp(self: &Arc<Self>, target: &Target) -> Result<BoxIo> {
        let addr = target.to_string();
        let (mut tx, mut rx) = self.conn.open_bi().await.context("Hysteria open TCP")?;
        let mut buf = BytesMut::new();
        VarInt::from_u32(0x401).encode(&mut buf);
        VarInt::from_u32(addr.len() as u32).encode(&mut buf);
        buf.extend_from_slice(addr.as_bytes());
        VarInt::from_u32(0).encode(&mut buf);
        tx.write_all(&buf).await?;
        let status = rx.read_u8().await?;
        for _ in 0..2 {
            let mut skip = vec![0u8; read_length(&mut rx).await?];
            rx.read_exact(&mut skip).await?;
        }
        ensure!(status == 0, "Hysteria TCP destination rejected");
        Ok(Box::new(Attached {
            io: tokio::io::join(rx, tx),
            _hold: self.clone(),
        }))
    }
    pub fn udp(self: &Arc<Self>, target: &Target) -> Result<Datagram> {
        ensure!(self.udp_enabled, "Hysteria server disabled UDP");
        let mtu = self
            .conn
            .max_datagram_size()
            .context("Hysteria UDP datagrams unavailable")?
            .min(self.udp_mtu);
        let (pipe, mut peer) = Datagram::pair("127.0.0.1:0".parse()?);
        let addr = target.to_string();
        let mut id = rand::random::<u32>();
        {
            let mut routes = self.routes.lock().unwrap();
            ensure!(routes.len() < 1024, "Hysteria UDP limit");
            while routes.contains_key(&id) {
                id = id.wrapping_add(1);
            }
            routes.insert(id, peer.tx.clone());
        }
        let session = self.clone();
        tokio::spawn(async move {
            'out: loop {
                tokio::select! {
                    data=peer.rx.recv()=>match data{
                        Some(d)=>{
                            let Ok(parts)=fragment::split(id,&addr,&d,mtu)else{continue};
                            for frame in parts{

                            if session.conn.send_datagram(frame).is_err(){break 'out}}
                        }
                        None=>break,
                    },
                    _=session.conn.closed()=>break,
                    _=peer.tx.closed()=>break,
                }
            }
            session.routes.lock().unwrap().remove(&id);
        });
        Ok(pipe)
    }
}
impl Drop for Session {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"");
    }
}
