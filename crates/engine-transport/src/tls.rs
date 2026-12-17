use std::collections::HashMap;
use std::io::Cursor;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use engine_core::{EngineError, TlsFingerprintSpec, TlsMetadata, TlsProfile, TlsVersionBound};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme, SupportedCipherSuite,
    SupportedProtocolVersion,
};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector as TokioRustlsConnector;

use crate::stream::TransportStream;

/// Pluggable TLS connector trait allowing `rustls` (default, with best-effort ClientHello
/// cipher/curve customization) or BoringSSL browser impersonation (`tls-boring`) without
/// changing upstream code.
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

/// Pure-Rust TLS connector backed by `rustls` + `webpki-roots`, honoring `TlsProfile`
/// browser presets (`chrome`, `firefox`, `safari`) via customized cipher-suite & key-exchange
/// group ordering.
#[derive(Clone, Debug, Default)]
pub struct RustlsConnector;

impl RustlsConnector {
    pub fn new() -> Self {
        Self
    }
}

/// Cached default Mozilla/WebPKI root CA store so we never clone ~140 root CAs per TLS dial.
fn default_root_cert_store() -> &'static Arc<RootCertStore> {
    static DEFAULT_ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    DEFAULT_ROOTS.get_or_init(|| {
        Arc::new(RootCertStore::from_iter(
            webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
        ))
    })
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct TlsConfigCacheKey {
    danger_accept_invalid_certs: bool,
    extra_roots_hash: [u8; 32],
    client_cert_hash: Option<[u8; 32]>,
    alpn: Vec<Vec<u8>>,
    impersonate_preset: Option<String>,
    fingerprint: Option<TlsFingerprintSpec>,
}

fn hash_slices(slices: &[Vec<u8>]) -> [u8; 32] {
    let mut h = Sha256::new();
    for s in slices {
        h.update((s.len() as u64).to_be_bytes());
        h.update(s);
    }
    h.finalize().into()
}

fn tls_config_cache() -> &'static RwLock<HashMap<TlsConfigCacheKey, Arc<ClientConfig>>> {
    static CACHE: OnceLock<RwLock<HashMap<TlsConfigCacheKey, Arc<ClientConfig>>>> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(HashMap::new()))
}

/// Build (or return a cached) `Arc<rustls::ClientConfig>` for `(profile, alpn)`.
/// Caching avoids rebuilding `RootCertStore` on every dial and preserves TLS 1.3 session tickets.
pub fn cached_rustls_client_config(
    alpn: &[Vec<u8>],
    profile: &TlsProfile,
) -> Result<Arc<ClientConfig>, EngineError> {
    let effective_alpn = profile.alpn_protocols.as_deref().unwrap_or(alpn).to_vec();
    let key = TlsConfigCacheKey {
        danger_accept_invalid_certs: profile.danger_accept_invalid_certs,
        extra_roots_hash: hash_slices(&profile.extra_root_certs_pem),
        client_cert_hash: profile.client_cert.as_ref().map(|cc| {
            let mut h = Sha256::new();
            h.update(&cc.cert_chain_pem);
            h.update(&cc.private_key_pem);
            h.finalize().into()
        }),
        alpn: effective_alpn,
        impersonate_preset: profile.impersonate_preset.clone(),
        fingerprint: profile.fingerprint.clone(),
    };

    if let Ok(guard) = tls_config_cache().read() {
        if let Some(cfg) = guard.get(&key) {
            return Ok(cfg.clone());
        }
    }

    let cfg = Arc::new(build_rustls_client_config(alpn, profile)?);
    if let Ok(mut guard) = tls_config_cache().write() {
        if guard.len() >= 256 {
            guard.clear();
        }
        guard.insert(key, cfg.clone());
    }
    Ok(cfg)
}

/// Build a `rustls::ClientConfig` from `TlsProfile` and ALPN protocols.
/// Shared by both `RustlsConnector` (TCP/TLS) and `engine-h3` (QUIC/HTTP/3).
pub fn build_rustls_client_config(
    alpn: &[Vec<u8>],
    profile: &TlsProfile,
) -> Result<ClientConfig, EngineError> {
    let root_store: Arc<RootCertStore> = if profile.extra_root_certs_pem.is_empty() {
        default_root_cert_store().clone()
    } else {
        let mut store = (**default_root_cert_store()).clone();
        for pem in &profile.extra_root_certs_pem {
            let mut cursor = Cursor::new(pem);
            let certs = rustls_pemfile::certs(&mut cursor)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| EngineError::Tls(format!("invalid extra root cert PEM: {e}")))?;
            for cert in certs {
                store
                    .add(cert)
                    .map_err(|e| EngineError::Tls(format!("failed adding root cert: {e}")))?;
            }
        }
        Arc::new(store)
    };

    let fp = profile.effective_fingerprint();
    let provider = Arc::new(build_crypto_provider(fp.as_ref()));
    let versions = select_protocol_versions(fp.as_ref());

    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&versions)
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

    if let Some(fp) = &fp {
        if !fp.session_tickets {
            config.resumption = rustls::client::Resumption::disabled();
        }
    }

    let effective_alpn = profile.alpn_protocols.as_deref().unwrap_or(alpn);
    config.alpn_protocols = effective_alpn.to_vec();
    Ok(config)
}

fn select_protocol_versions(
    fp: Option<&TlsFingerprintSpec>,
) -> Vec<&'static SupportedProtocolVersion> {
    let Some(fp) = fp else {
        return vec![&rustls::version::TLS13, &rustls::version::TLS12];
    };
    let allow_12 = !matches!(fp.min_version, Some(TlsVersionBound::Tls13));
    let allow_13 = !matches!(fp.max_version, Some(TlsVersionBound::Tls12));
    let mut versions = Vec::new();
    if allow_13 {
        versions.push(&rustls::version::TLS13);
    }
    if allow_12 {
        versions.push(&rustls::version::TLS12);
    }
    if versions.is_empty() {
        versions.push(&rustls::version::TLS13);
    }
    versions
}

fn build_crypto_provider(fp: Option<&TlsFingerprintSpec>) -> rustls::crypto::CryptoProvider {
    #[allow(deprecated)]
    let mut provider = rustls::crypto::ring::default_provider();
    let Some(fp) = fp else {
        return provider;
    };

    if !fp.cipher_suites.is_empty() {
        let mut ordered: Vec<SupportedCipherSuite> = Vec::new();
        for name in &fp.cipher_suites {
            if let Some(suite) = map_cipher_suite(name) {
                if !ordered.contains(&suite) {
                    ordered.push(suite);
                }
            }
        }
        if !ordered.is_empty() {
            provider.cipher_suites = ordered;
        }
    }

    if !fp.curves.is_empty() {
        let mut ordered_kx = Vec::new();
        for curve in &fp.curves {
            let kx = match curve.trim().to_ascii_uppercase().as_str() {
                "X25519" => Some(rustls::crypto::ring::kx_group::X25519),
                "P256" | "P-256" | "SECP256R1" | "PRIME256V1" => {
                    Some(rustls::crypto::ring::kx_group::SECP256R1)
                }
                "P384" | "P-384" | "SECP384R1" => Some(rustls::crypto::ring::kx_group::SECP384R1),
                _ => None,
            };
            if let Some(group) = kx {
                if !ordered_kx.iter().any(|g: &&dyn rustls::crypto::SupportedKxGroup| {
                    g.name() == group.name()
                }) {
                    ordered_kx.push(group);
                }
            }
        }
        if !ordered_kx.is_empty() {
            provider.kx_groups = ordered_kx;
        }
    }

    provider
}

fn map_cipher_suite(name: &str) -> Option<SupportedCipherSuite> {
    use rustls::crypto::ring::cipher_suite as cs;
    match name.trim().to_ascii_uppercase().as_str() {
        "TLS_AES_128_GCM_SHA256" | "TLS13_AES_128_GCM_SHA256" => Some(cs::TLS13_AES_128_GCM_SHA256),
        "TLS_AES_256_GCM_SHA384" | "TLS13_AES_256_GCM_SHA384" => Some(cs::TLS13_AES_256_GCM_SHA384),
        "TLS_CHACHA20_POLY1305_SHA256" | "TLS13_CHACHA20_POLY1305_SHA256" => {
            Some(cs::TLS13_CHACHA20_POLY1305_SHA256)
        }
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" | "ECDHE-ECDSA-AES128-GCM-SHA256" => {
            Some(cs::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
        }
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" | "ECDHE-ECDSA-AES256-GCM-SHA384" => {
            Some(cs::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)
        }
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" | "ECDHE-ECDSA-CHACHA20-POLY1305" => {
            Some(cs::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256)
        }
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" | "ECDHE-RSA-AES128-GCM-SHA256" => {
            Some(cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
        }
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" | "ECDHE-RSA-AES256-GCM-SHA384" => {
            Some(cs::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)
        }
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" | "ECDHE-RSA-CHACHA20-POLY1305" => {
            Some(cs::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256)
        }
        _ => None,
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
        let config = cached_rustls_client_config(alpn, profile)?;
        let connector = TokioRustlsConnector::from(config);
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

/// Minimal raw TLS `ClientHello` parser useful for verifying JA3/JA4 wire fingerprints in tests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedClientHello {
    pub cipher_suites: Vec<u16>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub supported_groups: Vec<u16>,
}

/// Parse a raw TLS record containing a `ClientHello` handshake message.
pub fn parse_client_hello(record: &[u8]) -> Option<ParsedClientHello> {
    if record.len() < 9 || record[0] != 0x16 {
        return None;
    }
    let record_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    let payload = record.get(5..5 + record_len)?;
    if payload.len() < 4 || payload[0] != 0x01 {
        return None;
    }
    let hs_len = ((payload[1] as usize) << 16) | ((payload[2] as usize) << 8) | (payload[3] as usize);
    let body = payload.get(4..4 + hs_len)?;

    // client_version (2) + random (32)
    let mut pos = 34usize;
    let sid_len = *body.get(pos)? as usize;
    pos += 1 + sid_len;

    let cs_len = u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]) as usize;
    pos += 2;
    let cs_bytes = body.get(pos..pos + cs_len)?;
    pos += cs_len;
    let mut cipher_suites = Vec::with_capacity(cs_len / 2);
    for &[hi, lo] in cs_bytes.as_chunks::<2>().0 {
        cipher_suites.push(u16::from_be_bytes([hi, lo]));
    }

    let comp_len = *body.get(pos)? as usize;
    pos += 1 + comp_len;

    let mut out = ParsedClientHello {
        cipher_suites,
        ..Default::default()
    };

    if pos + 2 > body.len() {
        return Some(out);
    }
    let ext_total = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let mut ext_end = (pos + ext_total).min(body.len());
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[pos], body[pos + 1]]);
        let ext_len = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
        pos += 4;
        let Some(ext_data) = body.get(pos..pos + ext_len) else {
            break;
        };
        pos += ext_len;

        match ext_type {
            // server_name (SNI)
            0x0000 if ext_data.len() >= 5 => {
                let name_len = u16::from_be_bytes([ext_data[3], ext_data[4]]) as usize;
                if let Some(name) = ext_data.get(5..5 + name_len) {
                    out.sni = Some(String::from_utf8_lossy(name).into_owned());
                }
            }
            // supported_groups
            0x000a if ext_data.len() >= 2 => {
                let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                if let Some(list) = ext_data.get(2..2 + list_len) {
                    for &[hi, lo] in list.as_chunks::<2>().0 {
                        out.supported_groups.push(u16::from_be_bytes([hi, lo]));
                    }
                }
            }
            // ALPN
            0x0010 if ext_data.len() >= 2 => {
                let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
                let mut ap = 2;
                let end = (2 + list_len).min(ext_data.len());
                while ap < end {
                    let plen = ext_data[ap] as usize;
                    ap += 1;
                    if let Some(p) = ext_data.get(ap..ap + plen) {
                        out.alpn.push(String::from_utf8_lossy(p).into_owned());
                    }
                    ap += plen;
                }
            }
            _ => {}
        }
        ext_end = ext_end.min(body.len());
    }

    Some(out)
}
