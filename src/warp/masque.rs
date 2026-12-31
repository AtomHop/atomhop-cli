//! Single authenticated RFC 9297 CONNECT-IP session. Only IP packets for
//! this request's context 0 reach the in-process interface.
use super::enroll::Device;
use crate::tls::{self, Pin};
use anyhow::{Context, Result, ensure};
use bytes::{Bytes, BytesMut};
use quinn::{Connection, Endpoint, EndpointConfig, VarInt};
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::{net::SocketAddr, sync::Arc, time::Duration};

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

impl Session {
    pub async fn connect(device: &Device) -> Result<Self> {
        #[cfg(test)]
        if let Some(addr) = super::stack::lab::ENDPOINT.get() {
            return Self::dial(device, addr.port()).await;
        }
        // Only ports documented for Cloudflare's UDP MASQUE service.
        use futures_util::{StreamExt, stream::FuturesUnordered};
        let mut attempts = FuturesUnordered::new();
        for (i, port) in [443u16, 8443, 500, 4500, 4443, 1701, 8095]
            .into_iter()
            .enumerate()
        {
            attempts.push(async move {
                if i > 0 {
                    tokio::time::sleep(Duration::from_millis(1150 * i as u64)).await;
                }
                Self::dial(device, port).await
            });
        }
        let mut failure = None;
        while let Some(result) = attempts.next().await {
            match result {
                Ok(session) => return Ok(session),
                Err(e) => failure = Some(e),
            }
        }
        Err(failure.context("no MASQUE endpoint")?)
    }
    async fn dial(device: &Device, port: u16) -> Result<Self> {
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
