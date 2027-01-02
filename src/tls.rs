use anyhow::{Context, Result};
use rustls::{
    ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use sha2::{Digest, Sha256};
use std::sync::Arc;

// Use the same provider as Quinn and the TLS client for consistent
// CertificateVerify support on static Linux builds.
#[allow(deprecated)]
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    static RING: std::sync::OnceLock<Arc<rustls::crypto::CryptoProvider>> =
        std::sync::OnceLock::new();
    RING.get_or_init(|| Arc::new(rustls::crypto::ring::default_provider()))
        .clone()
}

/// Both pin modes require proof of possession in CertificateVerify. The peer's
/// key is bound either by enrollment over WebPKI or a user-supplied leaf hash.
#[derive(Clone)]
pub enum Pin {
    PublicKey(Vec<u8>),
    Certificate([u8; 32]),
}
impl std::fmt::Debug for Pin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PinnedPeer")
    }
}
impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let valid = match self {
            Self::PublicKey(expected) => x509_parser::parse_x509_certificate(leaf.as_ref())
                .is_ok_and(|(_, cert)| cert.public_key().raw == expected),
            Self::Certificate(expected) => Sha256::digest(leaf.as_ref())[..] == expected[..],
        };
        if valid {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            msg,
            cert,
            sig,
            &provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            msg,
            cert,
            sig,
            &provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn config(pin: Option<Pin>) -> ClientConfig {
    let b = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("TLS provider supports TLS 1.2 and 1.3");
    match pin {
        Some(pin) => b
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(pin))
            .with_no_client_auth(),
        None => {
            // Only immutable public roots are shared. Session state,
            // per-node pins and fresh probe handshakes remain independent.
            static ROOTS: std::sync::OnceLock<Arc<RootCertStore>> = std::sync::OnceLock::new();
            let roots = ROOTS.get_or_init(|| {
                Arc::new(RootCertStore::from_iter(
                    webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
                ))
            });
            b.with_root_certificates(roots.clone())
                .with_no_client_auth()
        }
    }
}
pub fn name(s: &str) -> Result<ServerName<'static>> {
    ServerName::try_from(s.to_owned()).context("invalid TLS server name")
}

pub fn quic_config(
    mut config: ClientConfig,
    transport: quinn::TransportConfig,
) -> Result<quinn::ClientConfig> {
    config.alpn_protocols = vec![b"h3".to_vec()];
    let tls = quinn::crypto::rustls::QuicClientConfig::try_from(config)?;
    let mut client = quinn::ClientConfig::new(Arc::new(tls));
    client.transport_config(Arc::new(transport));
    Ok(client)
}
