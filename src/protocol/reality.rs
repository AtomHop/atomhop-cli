//! REALITY client authentication over the connection-local rustls hooks.
//! The distinct TLS dependency is confined to this transport. All other
//! TLS traffic, including device enrollment, uses upstream rustls.
use super::BoxIo;
use crate::config::{Node, Reality};
use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, Payload},
};
use anyhow::{Context, Result, ensure};
use bytes::{Buf, BytesMut};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use r::{
    Error,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{ActiveKeyExchange, SharedSecret, SupportedKxGroup},
};
use reality_rustls as r;
use sha2::{Sha256, Sha512};
use std::{
    fmt,
    io::{self, Read, Write},
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context as Cx, Poll, ready},
};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

type Secret = Zeroizing<[u8; 32]>;
type Binding = Arc<OnceLock<Secret>>;
fn auth_failure() -> Error {
    Error::General("REALITY authentication failed".into())
}
struct Exchange {
    secret: StaticSecret,
    public: PublicKey,
}
impl ActiveKeyExchange for Exchange {
    fn complete(self: Box<Self>, server: &[u8]) -> Result<SharedSecret, Error> {
        let peer = PublicKey::from(<[u8; 32]>::try_from(server).map_err(|_| auth_failure())?);
        let shared = self.secret.diffie_hellman(&peer);
        if !shared.was_contributory() {
            return Err(auth_failure());
        }
        Ok(SharedSecret::from(&shared.as_bytes()[..]))
    }
    fn pub_key(&self) -> &[u8] {
        self.public.as_bytes()
    }
    fn group(&self) -> r::NamedGroup {
        r::NamedGroup::X25519
    }
}
struct Hooks {
    opts: Reality,
    binding: Binding,
    shared: Option<Secret>,
}
impl fmt::Debug for Hooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RealityClient")
    }
}
impl r::reality::ClientHooks for Hooks {
    fn start_key_exchange(
        &mut self,
        group: &'static dyn SupportedKxGroup,
    ) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        if group.name() != r::NamedGroup::X25519 {
            return Err(auth_failure());
        }
        let secret = StaticSecret::random_from_rng(rand::rngs::OsRng);
        let public = PublicKey::from(&secret);
        let derived = secret.diffie_hellman(&PublicKey::from(self.opts.public));
        if !derived.was_contributory() {
            return Err(auth_failure());
        }
        self.shared = Some(Zeroizing::new(derived.to_bytes()));
        Ok(Box::new(Exchange { secret, public }))
    }
    fn session_id(&mut self, hello: &[u8]) -> Result<[u8; 32], Error> {
        if hello.len() < 71 || hello[38] != 32 {
            return Err(auth_failure());
        }
        let random = &hello[6..38];
        let mut auth = Secret::default();
        let shared = self.shared.take().ok_or_else(auth_failure)?;
        Hkdf::<Sha256>::new(Some(&random[..20]), &shared[..])
            .expand(b"REALITY", &mut auth[..])
            .map_err(|_| auth_failure())?;
        let mut data = [0u8; 16];
        data[..3].copy_from_slice(&[1, 8, 10]);
        data[4..8].copy_from_slice(&(crate::state::epoch() as u32).to_be_bytes());
        data[8..].copy_from_slice(&self.opts.short);
        let mut aad = hello.to_vec();
        aad[39..71].fill(0);
        let encrypted = Aes256Gcm::new_from_slice(&auth[..])
            .map_err(|_| auth_failure())?
            .encrypt(
                &aes_gcm::Nonce::from(
                    <[u8; 12]>::try_from(&random[20..]).expect("fixed client random"),
                ),
                Payload {
                    msg: &data,
                    aad: &aad,
                },
            )
            .map_err(|_| auth_failure())?;
        self.binding.set(auth).map_err(|_| auth_failure())?;
        encrypted.try_into().map_err(|_| auth_failure())
    }
    fn server_hello(&mut self, _: &[u8], _: &[u8]) -> Result<(), Error> {
        Ok(())
    }
}
struct Verify {
    binding: Binding,
    provider: r::crypto::WebPkiSupportedAlgorithms,
}
impl fmt::Debug for Verify {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RealityPeer")
    }
}
impl ServerCertVerifier for Verify {
    fn verify_server_cert(
        &self,
        leaf: &r::pki_types::CertificateDer<'_>,
        _: &[r::pki_types::CertificateDer<'_>],
        _: &r::pki_types::ServerName<'_>,
        _: &[u8],
        _: r::pki_types::UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let (rest, cert) =
            x509_parser::parse_x509_certificate(leaf.as_ref()).map_err(|_| auth_failure())?;
        let public = &cert.public_key().subject_public_key.data;
        if !rest.is_empty()
            || cert.public_key().algorithm.algorithm.to_id_string() != "1.3.101.112"
            || public.len() != 32
        {
            return Err(auth_failure());
        }
        let key = self.binding.get().ok_or_else(auth_failure)?;
        let mut mac =
            <Hmac<Sha512> as Mac>::new_from_slice(&key[..]).map_err(|_| auth_failure())?;
        mac.update(public);
        mac.verify_slice(&cert.signature_value.data)
            .map_err(|_| auth_failure())?;
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &r::pki_types::CertificateDer<'_>,
        _: &r::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(auth_failure())
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &r::pki_types::CertificateDer<'_>,
        sig: &r::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        r::crypto::verify_tls13_signature(msg, cert, sig, &self.provider)
    }
    fn supported_verify_schemes(&self) -> Vec<r::SignatureScheme> {
        self.provider.supported_schemes()
    }
}

pub async fn connect(
    raw: BoxIo,
    node: &Node,
    opts: Reality,
    read_direct: Arc<AtomicBool>,
) -> Result<BoxIo> {
    #[allow(deprecated)]
    let mut provider = r::crypto::ring::default_provider();
    provider.kx_groups = vec![r::crypto::ring::kx_group::X25519];
    let binding = Binding::default();
    let verify = Verify {
        binding: binding.clone(),
        provider: provider.signature_verification_algorithms,
    };
    let mut cfg = r::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&r::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verify))
        .with_no_client_auth();
    cfg.alpn_protocols = if node.alpn.is_empty() {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        node.alpn.clone()
    };
    let hooks = Hooks {
        opts,
        binding,
        shared: None,
    };
    let tls = r::ClientConnection::new_reality(
        Arc::new(cfg),
        crate::tls::name(&node.sni)?,
        Box::new(hooks),
    )?;
    let mut io = RealityIo {
        raw,
        tls,
        read_direct,
        record: Vec::new(),
        out: BytesMut::new(),
        closed: false,
    };
    while io.tls.is_handshaking() {
        io.flush().await?;
        let next = std::future::poll_fn(|cx| io.next_record(cx))
            .await
            .context("REALITY peer or handshake rejected")?;
        ensure!(next, "REALITY peer closed during handshake");
    }
    io.flush().await?;
    Ok(Box::new(io))
}

/// Keep record boundaries intact. When a verified Vision peer requests
/// downstream direct copy, no bytes of the next record may be consumed.
struct RealityIo {
    raw: BoxIo,
    tls: r::ClientConnection,
    read_direct: Arc<AtomicBool>,
    record: Vec<u8>,
    out: BytesMut,
    closed: bool,
}
impl RealityIo {
    fn next_record(&mut self, cx: &mut Cx<'_>) -> Poll<io::Result<bool>> {
        let mut tmp = [0; 8192];
        loop {
            let have = self.record.len();
            let need = if have < 5 {
                5
            } else {
                5 + u16::from_be_bytes([self.record[3], self.record[4]]) as usize
            };
            if need > 18437 {
                return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
            }
            if have == need && have >= 5 {
                let mut src = &self.record[..];
                while !src.is_empty() {
                    if self.tls.read_tls(&mut src)? == 0 {
                        return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
                    }
                    let info = self.tls.process_new_packets().map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::InvalidData,
                            "REALITY record verification failed",
                        )
                    })?;
                    self.closed |= info.peer_has_closed();
                }
                self.record.clear();
                return Poll::Ready(Ok(true));
            }
            let mut buf = ReadBuf::new(&mut tmp[..(need - have).min(8192)]);
            ready!(Pin::new(&mut self.raw).poll_read(cx, &mut buf))?;
            if buf.filled().is_empty() {
                return if have == 0 {
                    Poll::Ready(Ok(false))
                } else {
                    Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
                };
            }
            self.record.extend_from_slice(buf.filled());
        }
    }
    fn push(&mut self, cx: &mut Cx<'_>) -> Poll<io::Result<()>> {
        while self.tls.wants_write() || !self.out.is_empty() {
            if self.out.is_empty() {
                let mut encoded = Vec::new();
                self.tls.write_tls(&mut encoded)?;
                self.out.extend_from_slice(&encoded);
            }
            let n = ready!(Pin::new(&mut self.raw).poll_write(cx, &self.out))?;
            if n == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}
impl AsyncRead for RealityIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Cx<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            match self.tls.reader().read(buf.initialize_unfilled()) {
                Ok(n) => {
                    buf.advance(n);
                    return Poll::Ready(Ok(()));
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
            if self.read_direct.load(Ordering::Acquire) {
                return Pin::new(&mut self.raw).poll_read(cx, buf);
            }
            if self.closed {
                return Poll::Ready(Ok(()));
            }
            ready!(self.push(cx))?;
            if !ready!(self.next_record(cx))? {
                return Poll::Ready(Ok(()));
            }
        }
    }
}
impl AsyncWrite for RealityIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Cx<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.push(cx))?;
        let n = self.tls.writer().write(data)?;
        if let Poll::Ready(r) = self.push(cx) {
            r?
        }
        Poll::Ready(Ok(n))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Cx<'_>) -> Poll<io::Result<()>> {
        ready!(self.push(cx))?;
        Pin::new(&mut self.raw).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Cx<'_>) -> Poll<io::Result<()>> {
        self.tls.send_close_notify();
        ready!(self.push(cx))?;
        Pin::new(&mut self.raw).poll_shutdown(cx)
    }
}
