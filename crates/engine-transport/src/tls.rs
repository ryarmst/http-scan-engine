use std::io::Cursor;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use engine_core::{EngineError, TlsMetadata, TlsProfile};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector as TokioRustlsConnector;

use crate::stream::TransportStream;

/// Pluggable TLS connector trait allowing `rustls` (default) or future BoringSSL browser
/// impersonation (`tls-boring` in Milestone 5) without changing upstream code.
#[async_trait]
pub trait TlsConnector: Send + Sync {
    async fn connect(
        &self,
        stream: TcpStream,
        sni: &str,
        alpn: &[Vec<u8>],
        profile: &TlsProfile,
        timeout: Duration,
    ) -> Result<(TransportStream, TlsMetadata, Duration), EngineError>;
}

/// Pure-Rust TLS connector backed by `rustls` + `webpki-roots`.
#[derive(Clone, Debug, Default)]
pub struct RustlsConnector;

impl RustlsConnector {
    pub fn new() -> Self {
        Self
    }

    fn build_client_config(
        &self,
        alpn: &[Vec<u8>],
        profile: &TlsProfile,
    ) -> Result<ClientConfig, EngineError> {
        let mut root_store = RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        );

        for pem in &profile.extra_root_certs_pem {
            let mut cursor = Cursor::new(pem);
            let certs = rustls_pemfile::certs(&mut cursor)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| EngineError::Tls(format!("invalid extra root cert PEM: {e}")))?;
            for cert in certs {
                root_store
                    .add(cert)
                    .map_err(|e| EngineError::Tls(format!("failed adding root cert: {e}")))?;
            }
        }

        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| EngineError::Tls(format!("rustls protocol versions error: {e}")))?;

        let builder = if profile.danger_accept_invalid_certs {
            builder
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(NoCertificateVerification))
        } else {
            builder.with_root_certificates(root_store)
        };

        let mut config = if let Some(client_cert) = &profile.client_cert {
            let mut cert_cursor = Cursor::new(&client_cert.cert_chain_pem);
            let certs = rustls_pemfile::certs(&mut cert_cursor)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| EngineError::Tls(format!("invalid client cert PEM: {e}")))?;
            let mut key_cursor = Cursor::new(&client_cert.private_key_pem);
            let key = rustls_pemfile::private_key(&mut key_cursor)
                .map_err(|e| EngineError::Tls(format!("invalid client key PEM: {e}")))?
                .ok_or_else(|| EngineError::Tls("no private key found in client_cert PEM".into()))?;
            builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| EngineError::Tls(format!("invalid mTLS cert/key pair: {e}")))?
        } else {
            builder.with_no_client_auth()
        };

        let effective_alpn = profile
            .alpn_protocols
            .as_deref()
            .unwrap_or(alpn);
        config.alpn_protocols = effective_alpn.to_vec();
        Ok(config)
    }
}

#[async_trait]
impl TlsConnector for RustlsConnector {
    async fn connect(
        &self,
        stream: TcpStream,
        sni: &str,
        alpn: &[Vec<u8>],
        profile: &TlsProfile,
        timeout: Duration,
    ) -> Result<(TransportStream, TlsMetadata, Duration), EngineError> {
        let config = self.build_client_config(alpn, profile)?;
        let connector = TokioRustlsConnector::from(Arc::new(config));
        let server_name = ServerName::try_from(sni.to_string())
            .map_err(|e| EngineError::Tls(format!("invalid SNI '{sni}': {e}")))?;

        let start = Instant::now();
        let tls_stream = tokio::time::timeout(timeout, connector.connect(server_name, stream))
            .await
            .map_err(|_| EngineError::Timeout {
                stage: "tls_handshake",
                detail: format!("TLS handshake timed out for SNI '{sni}'"),
            })?
            .map_err(|e| EngineError::Tls(format!("TLS handshake failed for '{sni}': {e}")))?;
        let elapsed = start.elapsed();

        let (_, conn) = tls_stream.get_ref();
        let version = conn.protocol_version().map(|v| format!("{v:?}"));
        let cipher_suite = conn
            .negotiated_cipher_suite()
            .map(|cs| format!("{:?}", cs.suite()));
        let negotiated_alpn = conn
            .alpn_protocol()
            .map(|b| String::from_utf8_lossy(b).into_owned());
        let peer_cert_sha256 = conn
            .peer_certificates()
            .map(|certs| {
                certs
                    .iter()
                    .map(|c| {
                        let d = Sha256::digest(c.as_ref());
                        d.iter().map(|b| format!("{b:02x}")).collect::<String>()
                    })
                    .collect()
            })
            .unwrap_or_default();

        let meta = TlsMetadata {
            version,
            cipher_suite,
            alpn: negotiated_alpn,
            sni: Some(sni.to_string()),
            peer_cert_sha256,
        };

        Ok((TransportStream::Tls(Box::new(tls_stream)), meta, elapsed))
    }
}

/// Opt-in verifier used ONLY when `TlsProfile::danger_accept_invalid_certs` is explicitly true.
#[derive(Debug)]
struct NoCertificateVerification;

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        #[allow(deprecated)]
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
