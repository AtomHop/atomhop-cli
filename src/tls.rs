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

#[derive(Debug)]
struct SkipVerify;
impl ServerCertVerifier for SkipVerify {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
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
pub fn node_config(pin: Option<[u8; 32]>, skip_cert_verify: bool) -> ClientConfig {
    if let Some(hash) = pin {
        return config(Some(Pin::Certificate(hash)));
    }
    if skip_cert_verify {
        return ClientConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("TLS provider supports TLS 1.2 and 1.3")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipVerify))
            .with_no_client_auth();
    }
    config(None)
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

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::pki_types::PrivatePkcs8KeyDer;

    async fn handshake(
        server_cfg: Arc<rustls::ServerConfig>,
        client_cfg: ClientConfig,
        sni: &str,
    ) -> Result<()> {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let acceptor = tokio_rustls::TlsAcceptor::from(server_cfg);
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let server = tokio::spawn(async move { acceptor.accept(server_io).await });
        let client = connector.connect(name(sni)?, client_io).await;
        let _ = server.await;
        client?;
        Ok(())
    }

    #[tokio::test]
    async fn node_config_honors_skip_cert_verify_and_pin_precedence() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["selfsigned.test".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let pin: [u8; 32] = Sha256::digest(cert.der().as_ref()).into();
        let server_cfg = Arc::new(
            rustls::ServerConfig::builder_with_provider(provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
                )
                .unwrap(),
        );

        assert!(
            handshake(
                server_cfg.clone(),
                node_config(None, false),
                "selfsigned.test"
            )
            .await
            .is_err()
        );
        assert!(
            handshake(server_cfg.clone(), node_config(None, true), "other.test")
                .await
                .is_ok()
        );
        assert!(
            handshake(
                server_cfg.clone(),
                node_config(Some(pin), true),
                "other.test"
            )
            .await
            .is_ok()
        );
        assert!(
            handshake(
                server_cfg,
                node_config(Some([0; 32]), true),
                "selfsigned.test"
            )
            .await
            .is_err()
        );
    }
}
