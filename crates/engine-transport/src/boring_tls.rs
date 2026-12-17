//! Feature-gated BoringSSL `TlsConnector` (`tls-boring`) providing full browser TLS
//! impersonation (GREASE, extension permutation, cipher/curve/sigalg ordering, ALPN, mTLS).

use std::pin::Pin;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use boring::pkey::PKey;
use boring::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
use boring::x509::store::X509StoreBuilder;
use boring::x509::X509;
use engine_core::{EngineError, TlsMetadata, TlsProfile, TlsVersionBound};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;

use crate::stream::TransportStream;
use crate::tls::TlsConnector;

/// BoringSSL-backed `TlsConnector` enabling full Chrome/Firefox/Safari JA3/JA4 ClientHello
/// impersonation when compiled with `--features tls-boring`.
#[derive(Clone, Debug, Default)]
pub struct BoringTlsConnector;

impl BoringTlsConnector {
    pub fn new() -> Self {
        Self
    }

    fn build_connector(
        &self,
        alpn: &[Vec<u8>],
        profile: &TlsProfile,
    ) -> Result<SslConnector, EngineError> {
        let mut builder = SslConnector::builder(SslMethod::tls_client())
            .map_err(|e| EngineError::Tls(format!("boring SslConnector::builder failed: {e}")))?;

        if profile.danger_accept_invalid_certs {
            builder.set_verify(SslVerifyMode::NONE);
        } else {
            builder.set_verify(SslVerifyMode::PEER);
            if !profile.extra_root_certs_pem.is_empty() {
                let mut store = X509StoreBuilder::new()
                    .map_err(|e| EngineError::Tls(format!("boring X509StoreBuilder: {e}")))?;
                store
                    .set_default_paths()
                    .map_err(|e| EngineError::Tls(format!("boring default roots: {e}")))?;
                for pem in &profile.extra_root_certs_pem {
                    for cert in X509::stack_from_pem(pem)
                        .map_err(|e| EngineError::Tls(format!("boring extra root PEM: {e}")))?
                    {
                        store
                            .add_cert(cert)
                            .map_err(|e| EngineError::Tls(format!("boring add_cert: {e}")))?;
                    }
                }
                builder
                    .set_verify_cert_store(store.build())
                    .map_err(|e| EngineError::Tls(format!("boring set_verify_cert_store: {e}")))?;
            }
        }

        if let Some(client_cert) = &profile.client_cert {
            let certs = X509::stack_from_pem(&client_cert.cert_chain_pem)
                .map_err(|e| EngineError::Tls(format!("boring mTLS cert PEM: {e}")))?;
            let leaf = certs
                .first()
                .ok_or_else(|| EngineError::Tls("empty mTLS cert_chain_pem".into()))?;
            builder
                .set_certificate(leaf)
                .map_err(|e| EngineError::Tls(format!("boring set_certificate: {e}")))?;
            for extra in certs.iter().skip(1) {
                builder
                    .add_extra_chain_cert(extra.to_owned())
                    .map_err(|e| EngineError::Tls(format!("boring add_extra_chain_cert: {e}")))?;
            }
            let pkey = PKey::private_key_from_pem(&client_cert.private_key_pem)
                .map_err(|e| EngineError::Tls(format!("boring mTLS private key PEM: {e}")))?;
            builder
                .set_private_key(&pkey)
                .map_err(|e| EngineError::Tls(format!("boring set_private_key: {e}")))?;
        }

        if let Some(fp) = profile.effective_fingerprint() {
            builder.set_grease_enabled(fp.grease);
            builder.set_permute_extensions(fp.permute_extensions);

            if let Some(min_v) = fp.min_version {
                let v = match min_v {
                    TlsVersionBound::Tls12 => SslVersion::TLS1_2,
                    TlsVersionBound::Tls13 => SslVersion::TLS1_3,
                };
                builder
                    .set_min_proto_version(Some(v))
                    .map_err(|e| EngineError::Tls(format!("boring set_min_proto_version: {e}")))?;
            }
            if let Some(max_v) = fp.max_version {
                let v = match max_v {
                    TlsVersionBound::Tls12 => SslVersion::TLS1_2,
                    TlsVersionBound::Tls13 => SslVersion::TLS1_3,
                };
                builder
                    .set_max_proto_version(Some(v))
                    .map_err(|e| EngineError::Tls(format!("boring set_max_proto_version: {e}")))?;
            }

            if !fp.cipher_suites.is_empty() {
                let cipher_list = fp
                    .cipher_suites
                    .iter()
                    .map(|c| iana_to_boring_cipher(c))
                    .collect::<Vec<_>>()
                    .join(":");
                builder
                    .set_cipher_list(&cipher_list)
                    .map_err(|e| EngineError::Tls(format!("boring set_cipher_list: {e}")))?;
            }

            if !fp.curves.is_empty() {
                let curves = fp
                    .curves
                    .iter()
                    .map(|c| match c.trim().to_ascii_uppercase().as_str() {
                        "P256" | "SECP256R1" => "P-256",
                        "P384" | "SECP384R1" => "P-384",
                        "P521" | "SECP521R1" => "P-521",
                        _ => c.as_str(),
                    })
                    .collect::<Vec<_>>()
                    .join(":");
                builder
                    .set_curves_list(&curves)
                    .map_err(|e| EngineError::Tls(format!("boring set_curves_list: {e}")))?;
            }

            if !fp.sigalgs.is_empty() {
                let sigalgs = fp.sigalgs.join(":");
                builder
                    .set_sigalgs_list(&sigalgs)
                    .map_err(|e| EngineError::Tls(format!("boring set_sigalgs_list: {e}")))?;
            }
        }

        let effective_alpn = profile.alpn_protocols.as_deref().unwrap_or(alpn);
        if !effective_alpn.is_empty() {
            let mut wire = Vec::new();
            for proto in effective_alpn {
                if proto.len() <= 255 {
                    wire.push(proto.len() as u8);
                    wire.extend_from_slice(proto);
                }
            }
            builder
                .set_alpn_protos(&wire)
                .map_err(|e| EngineError::Tls(format!("boring set_alpn_protos: {e}")))?;
        }

        Ok(builder.build())
    }
}

fn iana_to_boring_cipher(name: &str) -> &str {
    match name.trim() {
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => "ECDHE-ECDSA-AES128-GCM-SHA256",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => "ECDHE-RSA-AES128-GCM-SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => "ECDHE-ECDSA-AES256-GCM-SHA384",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => "ECDHE-RSA-AES256-GCM-SHA384",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => "ECDHE-ECDSA-CHACHA20-POLY1305",
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => "ECDHE-RSA-CHACHA20-POLY1305",
        other => other,
    }
}

#[async_trait]
impl TlsConnector for BoringTlsConnector {
    async fn connect(
        &self,
        stream: TcpStream,
        sni: &str,
        alpn: &[Vec<u8>],
        profile: &TlsProfile,
        timeout: Duration,
    ) -> Result<(TransportStream, TlsMetadata, Duration), EngineError> {
        let connector = self.build_connector(alpn, profile)?;
        let config = connector
            .configure()
            .map_err(|e| EngineError::Tls(format!("boring configure failed: {e}")))?;

        let start = Instant::now();
        let ssl_stream = tokio::time::timeout(timeout, tokio_boring::connect(config, sni, stream))
            .await
            .map_err(|_| EngineError::Timeout {
                stage: "tls_handshake",
                detail: format!("BoringSSL handshake timed out for SNI '{sni}'"),
            })?
            .map_err(|e| EngineError::Tls(format!("BoringSSL handshake failed for '{sni}': {e}")))?;
        let elapsed = start.elapsed();

        let ssl = Pin::new(&ssl_stream).ssl();
        let version = Some(ssl.version_str().to_string());
        let cipher_suite = ssl.current_cipher().map(|c| c.name().to_string());
        let negotiated_alpn = ssl
            .selected_alpn_protocol()
            .map(|b| String::from_utf8_lossy(b).into_owned());
        let peer_cert_sha256 = ssl
            .peer_cert_chain()
            .map(|chain| {
                chain
                    .iter()
                    .filter_map(|c| c.to_der().ok())
                    .map(|der| {
                        let d = Sha256::digest(&der);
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

        Ok((
            TransportStream::BoringTls(Box::new(ssl_stream)),
            meta,
            elapsed,
        ))
    }
}
