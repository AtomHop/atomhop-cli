//! Single authenticated RFC 9297 CONNECT-IP session. Only IP packets for
//! this request's context 0 reach the in-process interface.
use super::enroll::Device;
use crate::tls::{self, Pin};
use anyhow::{Context, Result, ensure};
use bytes::{Bytes, BytesMut};
use futures_util::{StreamExt, stream::FuturesUnordered};
use quinn::{Connection, Endpoint, EndpointConfig, VarInt};
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::{
    net::SocketAddr,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

pub struct Session {
    pub conn: Connection,
    prefix: Bytes,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    _endpoint: Endpoint,
}
impl Drop for Session {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"");
        for h in self.tasks.drain(..) {
            h.abort()
        }
    }
}

pub(super) fn crypto(d: &Device) -> Result<rustls::ClientConfig> {
    let pkcs8 = PrivatePkcs8KeyDer::from(d.pkcs8()?.to_vec());
    let pair =
        rcgen::KeyPair::from_pkcs8_der_and_sign_algo(&pkcs8, &rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new())?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::hours(1);
    params.not_after = now + time::Duration::days(1);
    let cert = params.self_signed(&pair)?;
    Ok(rustls::ClientConfig::builder_with_provider(tls::provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pin::PublicKey(d.pin.clone())))
        .with_client_auth_cert(vec![cert.der().clone()], pkcs8.into())?)
}

fn prefix(stream: u64) -> Result<Bytes> {
    use quinn_proto::coding::Codec;
    let mut b = BytesMut::with_capacity(9);
    VarInt::from_u64(stream / 4)?.encode(&mut b);
    b.extend_from_slice(&[0]);
    Ok(b.freeze())
}

struct Driver(Option<tokio::task::JoinHandle<()>>);
impl Drop for Driver {
    fn drop(&mut self) {
        if let Some(h) = self.0.take() {
            h.abort();
        }
    }
}

// Give the default port a head start. Even the final candidate starts
// within the cold resolver budget. Only a validated path wins.
const PORTS: [u16; 7] = [443, 8443, 500, 4500, 4443, 1701, 8095];
// Give a completed QUIC handshake time for CONNECT-IP. A silent
// network still gets the whole fallback list within 2.1 seconds.
const CONNECT_GRACE: Duration = Duration::from_millis(800);
const MAX_PROOF_GRACE: Duration = Duration::from_millis(450);
fn launch_delay(index: usize) -> Duration {
    match index {
        0 => Duration::ZERO,
        _ => Duration::from_millis(450 + 330 * (index as u64 - 1)),
    }
}

fn ports(preferred: Option<u16>) -> [u16; PORTS.len()] {
    let mut order = PORTS;
    if let Some(index) = order.iter().position(|&port| Some(port) == preferred) {
        order[..=index].rotate_right(1);
    }
    order
}

/// Shared only for one negotiation. Hold speculative dials briefly when
/// QUIC is already authenticated. A silent network still uses the full
/// schedule, and a stalled CONNECT-IP cannot block the other attempts.
#[derive(Default)]
pub(super) struct PortRace {
    authenticated: AtomicBool,
    proof_until: OnceLock<tokio::time::Instant>,
}

impl PortRace {
    fn proving(&self, rtt: Duration) {
        // Give the first accepted session time for an IP round trip.
        // A second session cannot move the deadline or serialise attempts.
        self.proof_until.get_or_init(|| {
            tokio::time::Instant::now() + rtt.saturating_mul(2).min(MAX_PROOF_GRACE)
        });
    }

    pub(super) async fn wait(&self, index: usize) {
        if index == 0 {
            return;
        }
        let at = tokio::time::Instant::now() + launch_delay(index);
        tokio::time::sleep_until(at).await;
        if self.authenticated.load(Ordering::Relaxed) {
            let checkpoint = at + CONNECT_GRACE;
            tokio::time::sleep_until(checkpoint).await;
            if let Some(&deadline) = self.proof_until.get()
                && deadline > tokio::time::Instant::now()
            {
                tokio::time::sleep_until(deadline.min(checkpoint + MAX_PROOF_GRACE)).await;
            }
        }
    }

    async fn first_ready<T, F: Future<Output = Result<T>>>(
        &self,
        preferred: Option<u16>,
        try_port: impl Fn(u16) -> F,
    ) -> Result<T> {
        let mut attempts = FuturesUnordered::new();
        for (i, port) in ports(preferred).into_iter().enumerate() {
            let run = &try_port;
            attempts.push(async move {
                self.wait(i).await;
                run(port).await
            });
        }
        let mut failure = None;
        while let Some(result) = attempts.next().await {
            match result {
                Ok(value) => return Ok(value),
                Err(e) => failure = Some(e),
            }
        }
        Err(failure.context("no MASQUE endpoint")?)
    }

    pub(super) async fn connect<T, F: Future<Output = Result<T>>>(
        &self,
        device: &Device,
        preferred: Option<u16>,
        check: impl Fn(Session) -> F,
    ) -> Result<T> {
        // Build the short-lived client identity once per negotiation.
        let mut transport = quinn::TransportConfig::default();
        transport
            .keep_alive_interval(Some(Duration::from_secs(12)))
            .max_idle_timeout(Some(Duration::from_secs(35).try_into()?))
            // Leave room for the outer UDP and IP headers. A stable envelope
            // also prevents MTU probing from delaying an encapsulated Initial.
            .initial_mtu(1350)
            .min_mtu(1350)
            .mtu_discovery_config(None)
            .datagram_receive_buffer_size(Some(1024 * 1024))
            .datagram_send_buffer_size(1024 * 1024);
        let client = tls::quic_config(crypto(device)?, transport)?;
        let attempt = |port| {
            let client = client.clone();
            let check = &check;
            async move {
                let session = Session::dial(device, port, client, &self.authenticated).await?;
                self.proving(session.conn.rtt());
                check(session).await
            }
        };
        #[cfg(test)]
        if let Some(addr) = super::stack::lab::ENDPOINT.get() {
            return attempt(addr.port()).await;
        }
        self.first_ready(preferred, attempt).await
    }
}

impl Session {
    pub async fn connect(device: &Device) -> Result<Self> {
        PortRace::default()
            .connect(device, None, |s| async { Ok(s) })
            .await
    }
    async fn dial(
        device: &Device,
        port: u16,
        client: quinn::ClientConfig,
        authenticated: &AtomicBool,
    ) -> Result<Self> {
        let started = std::time::Instant::now();
        super::progress("h3", port, "start", started);
        let mut settings = EndpointConfig::default();
        settings.cid_generator(|| Box::new(quinn_proto::RandomConnectionIdGenerator::new(20)));
        let udp = std::net::UdpSocket::bind("0.0.0.0:0")?;
        let endpoint = Endpoint::new(settings, None, udp, Arc::new(quinn::TokioRuntime))?;
        let addr = SocketAddr::from((device.endpoint, port));
        let conn = endpoint
            .connect_with(client, addr, "consumer-masque.cloudflareclient.com")?
            .await
            .map_err(|e| {
                anyhow::anyhow!(
                    "WARP QUIC/mTLS failed ({})",
                    match e {
                        quinn::ConnectionError::TimedOut => "timeout",
                        quinn::ConnectionError::TransportError(_) => "TLS or transport error",
                        quinn::ConnectionError::ConnectionClosed(_) => "peer closed",
                        _ => "connection error",
                    }
                )
            })?;
        authenticated.store(true, Ordering::Relaxed);
        super::progress("h3", port, "quic", started);
        let (mut driver, mut sender) = h3::client::builder()
            .enable_extended_connect(true)
            .enable_datagram(true)
            .build::<_, _, Bytes>(h3_quinn::Connection::new(conn.clone()))
            .await
            .context("WARP HTTP/3")?;
        let mut background = Driver(Some(tokio::spawn(async move {
            let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
        })));
        let req = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("https://cloudflareaccess.com/")
            .header("capsule-protocol", "?1")
            .header("user-agent", "")
            .extension(h3::ext::Protocol::CF_CONNECT_IP)
            .body(())?;
        let mut stream = sender.send_request(req).await.context("WARP CONNECT-IP")?;
        let status = stream
            .recv_response()
            .await
            .context("WARP CONNECT-IP response")?
            .status();
        ensure!(
            status == 200,
            "WARP CONNECT-IP rejected ({})",
            status.as_u16()
        );
        super::progress("h3", port, "accepted", started);
        let prefix = prefix(stream.id().into_inner())?;
        if crate::probe::diagnostic_enabled() {
            eprintln!(
                "probe stage=masque_h3 datagram_limit={} prefix={}",
                conn.max_datagram_size().unwrap_or_default(),
                prefix.len()
            );
        }
        ensure!(
            conn.max_datagram_size().unwrap_or_default() >= prefix.len() + 1280,
            "WARP path MTU below 1280"
        );
        let ctl = conn.clone();
        let capsules = tokio::spawn(async move {
            while let Ok(Some(_)) = stream.recv_data().await {}
            ctl.close(0u32.into(), b"control stream ended");
            drop(sender);
        });
        Ok(Self {
            conn,
            prefix,
            _endpoint: endpoint,
            tasks: vec![background.0.take().unwrap(), capsules],
        })
    }
    pub fn send(&self, packet: &[u8]) -> Result<()> {
        let mut datagram = BytesMut::with_capacity(self.prefix.len() + packet.len());
        datagram.extend_from_slice(&self.prefix);
        datagram.extend_from_slice(packet);
        self.conn.send_datagram(datagram.freeze())?;
        Ok(())
    }
    pub async fn receive(&self) -> Result<Bytes> {
        loop {
            let data = self.conn.read_datagram().await?;
            if data.starts_with(&self.prefix)
                && data.len() > self.prefix.len()
                && data.len() <= 1500 + self.prefix.len()
            {
                return Ok(data.slice(self.prefix.len()..));
            }
        }
    }
}

#[cfg(test)]
mod schedule_tests {
    use super::*;
    #[test]
    fn proof_grace_is_bounded_and_cannot_be_renewed() {
        let race = PortRace::default();
        let start = tokio::time::Instant::now();
        race.proving(Duration::from_secs(8));
        let deadline = *race.proof_until.get().unwrap();
        assert!(deadline >= start + MAX_PROOF_GRACE);
        assert!(deadline <= tokio::time::Instant::now() + MAX_PROOF_GRACE);
        race.proving(Duration::ZERO);
        assert_eq!(race.proof_until.get(), Some(&deadline));

        let fast = PortRace::default();
        fast.proving(Duration::from_millis(15));
        assert!(
            *fast.proof_until.get().unwrap()
                <= tokio::time::Instant::now() + Duration::from_millis(30)
        );
    }

    #[test]
    fn only_a_known_port_can_change_the_head_start() {
        assert_eq!(ports(None), PORTS);
        assert_eq!(ports(Some(1)), PORTS);
        for port in PORTS {
            let order = ports(Some(port));
            assert_eq!(order[0], port);
            let others: Vec<_> = PORTS.into_iter().filter(|p| *p != port).collect();
            assert_eq!(&order[1..], others.as_slice());
        }
    }

    #[tokio::test]
    async fn first_authenticated_port_cannot_win_before_its_ip_check() {
        let race = PortRace::default();
        let checking = &AtomicBool::new(false);
        let result = race.first_ready(None, |port| async move {
            if port == PORTS[0] {
                checking.store(true, Ordering::Relaxed);
                std::future::pending::<()>().await;
            }
            assert!(checking.load(Ordering::Relaxed));
            Ok(port)
        });
        let winner = tokio::time::timeout(Duration::from_secs(3), result)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(winner, PORTS[1]);
    }

    #[tokio::test]
    async fn failed_data_check_keeps_backup_and_stops_after_verified_winner() {
        let race = PortRace::default();
        let calls = &std::sync::atomic::AtomicUsize::new(0);
        let winner = race
            .first_ready(Some(8443), |port| async move {
                calls.fetch_add(1, Ordering::Relaxed);
                ensure!(port != 8443, "control succeeded but no IP response");
                Ok(port)
            })
            .await
            .unwrap();
        assert_eq!(winner, 443);
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn successful_preferred_path_uses_only_one_attempt() {
        let race = PortRace::default();
        let winner = race
            .first_ready(Some(1701), |port| async move {
                assert_eq!(port, 1701);
                Ok(port)
            })
            .await
            .unwrap();
        assert_eq!(winner, 1701);
    }

    #[test]
    fn silent_and_progressing_ports_fit_the_cold_deadline() {
        assert_eq!(launch_delay(0), Duration::ZERO);
        assert!((1..PORTS.len()).all(|i| launch_delay(i - 1) < launch_delay(i)));
        let last = launch_delay(PORTS.len() - 1);
        assert_eq!(last, Duration::from_millis(2100));
        assert!(last + CONNECT_GRACE + MAX_PROOF_GRACE < Duration::from_millis(3500));
    }
}
