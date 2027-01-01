use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::{
    Attribution, BatchId, DerivedField, EngineError, ExchangeRecord, ProtocolPreference,
    SafetyClass, Target, WireRequest,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeoutConfig {
    pub connect: Duration,
    pub tls_handshake: Duration,
    pub read: Duration,
    pub total: Duration,
}

impl Default for TimeoutConfig {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(10),
            tls_handshake: Duration::from_secs(10),
            read: Duration::from_secs(30),
            total: Duration::from_secs(60),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum RedirectPolicy {
    /// Default for security scanners: inspect 3xx responses explicitly.
    #[default]
    FollowNone,
    Follow {
        max_hops: usize,
        preserve_auth_cross_origin: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientCertConfig {
    pub cert_chain_pem: Vec<u8>,
    pub private_key_pem: Vec<u8>,
}

/// TLS protocol version bound for browser impersonation profiles.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsVersionBound {
    Tls12,
    Tls13,
}

/// Low-level TLS ClientHello fingerprint specification used by `BoringTlsConnector` (`tls-boring`)
/// and best-effort ClientHello customization in `RustlsConnector`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TlsFingerprintSpec {
    #[serde(default)]
    pub min_version: Option<TlsVersionBound>,
    #[serde(default)]
    pub max_version: Option<TlsVersionBound>,
    /// Ordered TLS 1.3 + TLS 1.2 cipher suite names (IANA / OpenSSL naming).
    #[serde(default)]
    pub cipher_suites: Vec<String>,
    /// Ordered named elliptic curves / key-exchange groups (e.g. `X25519`, `P256`, `P384`).
    #[serde(default)]
    pub curves: Vec<String>,
    /// Ordered signature algorithms (BoringSSL `set_sigalgs_list` format).
    #[serde(default)]
    pub sigalgs: Vec<String>,
    /// Enable TLS GREASE values (RFC 8701) in ClientHello (BoringSSL).
    #[serde(default)]
    pub grease: bool,
    /// Enable random TLS extension permutation (Chrome 110+, BoringSSL).
    #[serde(default)]
    pub permute_extensions: bool,
    /// Certificate compression algorithms (`brotli`, `zlib`, `zstd`, BoringSSL).
    #[serde(default)]
    pub cert_compression: Vec<String>,
    /// Advertise ALPS (Application-Layer Protocol Settings) extension (Chrome, BoringSSL).
    #[serde(default)]
    pub alps: bool,
    /// Enable TLS session tickets.
    #[serde(default = "default_true_opt")]
    pub session_tickets: bool,
}

fn default_true_opt() -> bool {
    true
}

/// Pluggable TLS configuration designed for both `rustls` and BoringSSL impersonation (`tls-boring`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsProfile {
    /// Skip certificate chain verification (useful for local/staging self-signed targets).
    #[serde(default)]
    pub danger_accept_invalid_certs: bool,
    /// Additional trusted PEM root certificates (useful for local CAs / integration tests).
    #[serde(default)]
    pub extra_root_certs_pem: Vec<Vec<u8>>,
    /// Explicit ALPN protocol list override (e.g. `[b"http/1.1"]` or `[b"h2", b"http/1.1"]`).
    #[serde(default)]
    pub alpn_protocols: Option<Vec<Vec<u8>>>,
    /// Optional client certificate for mTLS.
    #[serde(default)]
    pub client_cert: Option<ClientCertConfig>,
    /// Named browser TLS impersonation preset (`chrome`, `firefox`, `safari`).
    #[serde(default)]
    pub impersonate_preset: Option<String>,
    /// Explicit low-level TLS ClientHello fingerprint overrides.
    #[serde(default)]
    pub fingerprint: Option<TlsFingerprintSpec>,
}

impl TlsProfile {
    /// Chrome-like TLS 1.2/1.3 profile (AES-128-GCM first, X25519 -> P256 -> P384, GREASE + extension permutation).
    pub fn chrome() -> Self {
        Self {
            impersonate_preset: Some("chrome".into()),
            alpn_protocols: Some(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
            fingerprint: Some(TlsFingerprintSpec {
                min_version: Some(TlsVersionBound::Tls12),
                max_version: Some(TlsVersionBound::Tls13),
                cipher_suites: vec![
                    "TLS_AES_128_GCM_SHA256".into(),
                    "TLS_AES_256_GCM_SHA384".into(),
                    "TLS_CHACHA20_POLY1305_SHA256".into(),
                    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256".into(),
                    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into(),
                    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".into(),
                    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".into(),
                    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256".into(),
                    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256".into(),
                ],
                curves: vec!["X25519".into(), "P256".into(), "P384".into()],
                sigalgs: vec![
                    "ecdsa_secp256r1_sha256".into(),
                    "rsa_pss_rsae_sha256".into(),
                    "rsa_pkcs1_sha256".into(),
                    "ecdsa_secp384r1_sha384".into(),
                    "rsa_pss_rsae_sha384".into(),
                    "rsa_pkcs1_sha384".into(),
                    "rsa_pss_rsae_sha512".into(),
                    "rsa_pkcs1_sha512".into(),
                ],
                grease: true,
                permute_extensions: true,
                cert_compression: vec!["brotli".into()],
                alps: true,
                session_tickets: true,
            }),
            ..Self::default()
        }
    }

    /// Firefox-like TLS 1.2/1.3 profile (AES-128-GCM -> ChaCha20 -> AES-256-GCM, X25519 -> P256 -> P384, no GREASE).
    pub fn firefox() -> Self {
        Self {
            impersonate_preset: Some("firefox".into()),
            alpn_protocols: Some(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
            fingerprint: Some(TlsFingerprintSpec {
                min_version: Some(TlsVersionBound::Tls12),
                max_version: Some(TlsVersionBound::Tls13),
                cipher_suites: vec![
                    "TLS_AES_128_GCM_SHA256".into(),
                    "TLS_CHACHA20_POLY1305_SHA256".into(),
                    "TLS_AES_256_GCM_SHA384".into(),
                    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256".into(),
                    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into(),
                    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256".into(),
                    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256".into(),
                    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".into(),
                    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".into(),
                ],
                curves: vec!["X25519".into(), "P256".into(), "P384".into()],
                sigalgs: vec![
                    "ecdsa_secp256r1_sha256".into(),
                    "ecdsa_secp384r1_sha384".into(),
                    "rsa_pss_rsae_sha256".into(),
                    "rsa_pss_rsae_sha384".into(),
                    "rsa_pss_rsae_sha512".into(),
                    "rsa_pkcs1_sha256".into(),
                    "rsa_pkcs1_sha384".into(),
                    "rsa_pkcs1_sha512".into(),
                ],
                grease: false,
                permute_extensions: false,
                cert_compression: vec!["zlib".into(), "brotli".into()],
                alps: false,
                session_tickets: true,
            }),
            ..Self::default()
        }
    }

    /// Safari-like TLS 1.2/1.3 profile (TLS 1.3 AES-256-GCM / ChaCha20 / AES-128-GCM, X25519 -> P256 -> P384, GREASE).
    pub fn safari() -> Self {
        Self {
            impersonate_preset: Some("safari".into()),
            alpn_protocols: Some(vec![b"h2".to_vec(), b"http/1.1".to_vec()]),
            fingerprint: Some(TlsFingerprintSpec {
                min_version: Some(TlsVersionBound::Tls12),
                max_version: Some(TlsVersionBound::Tls13),
                cipher_suites: vec![
                    "TLS_AES_256_GCM_SHA384".into(),
                    "TLS_CHACHA20_POLY1305_SHA256".into(),
                    "TLS_AES_128_GCM_SHA256".into(),
                    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".into(),
                    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256".into(),
                    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256".into(),
                    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".into(),
                    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".into(),
                    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256".into(),
                ],
                curves: vec!["X25519".into(), "P256".into(), "P384".into()],
                sigalgs: vec![
                    "ecdsa_secp256r1_sha256".into(),
                    "rsa_pss_rsae_sha256".into(),
                    "rsa_pkcs1_sha256".into(),
                    "ecdsa_secp384r1_sha384".into(),
                    "rsa_pss_rsae_sha384".into(),
                    "rsa_pkcs1_sha384".into(),
                    "rsa_pss_rsae_sha512".into(),
                    "rsa_pkcs1_sha512".into(),
                ],
                grease: true,
                permute_extensions: false,
                cert_compression: vec!["zlib".into()],
                alps: false,
                session_tickets: true,
            }),
            ..Self::default()
        }
    }

    /// Resolve a named browser preset (`chrome`, `firefox`, `safari`), case-insensitive.
    pub fn from_preset(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "chrome" | "chromium" => Some(Self::chrome()),
            "firefox" => Some(Self::firefox()),
            "safari" => Some(Self::safari()),
            _ => None,
        }
    }

    /// Resolve effective `TlsFingerprintSpec` from explicit `fingerprint` or `impersonate_preset`.
    pub fn effective_fingerprint(&self) -> Option<TlsFingerprintSpec> {
        if let Some(fp) = &self.fingerprint {
            return Some(fp.clone());
        }
        self.impersonate_preset
            .as_deref()
            .and_then(Self::from_preset)
            .and_then(|p| p.fingerprint)
    }
}

/// Pseudo-header ordering for HTTP/2 fingerprinting (e.g. Chrome `m,a,s,p` vs Firefox `m,p,a,s`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PseudoHeader {
    Method,
    Authority,
    Scheme,
    Path,
}

/// Low-level HTTP/2 wire profile controlling initial SETTINGS order/values,
/// initial connection WINDOW_UPDATE, and pseudo-header ordering (Akamai/JA4H fingerprint).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Http2Profile {
    pub initial_settings: Vec<(u16, u32)>,
    pub initial_connection_window_update: Option<u32>,
    pub pseudo_header_order: [PseudoHeader; 4],
    pub max_frame_size: usize,
}

impl Default for Http2Profile {
    fn default() -> Self {
        Self {
            initial_settings: vec![
                (0x1, 65536),  // HEADER_TABLE_SIZE
                (0x2, 0),      // ENABLE_PUSH
                (0x4, 131072), // INITIAL_WINDOW_SIZE
                (0x5, 16384),  // MAX_FRAME_SIZE
            ],
            initial_connection_window_update: Some(1_048_576),
            pseudo_header_order: [
                PseudoHeader::Method,
                PseudoHeader::Authority,
                PseudoHeader::Scheme,
                PseudoHeader::Path,
            ],
            max_frame_size: 16384,
        }
    }
}

impl Http2Profile {
    /// Chrome-like HTTP/2 SETTINGS order (`1,2,4,6`), connection window update (`15663105`),
    /// and `m,a,s,p` pseudo-header order.
    pub fn chrome() -> Self {
        Self {
            initial_settings: vec![
                (0x1, 65536),   // HEADER_TABLE_SIZE
                (0x2, 0),       // ENABLE_PUSH
                (0x4, 6291456), // INITIAL_WINDOW_SIZE
                (0x6, 262144),  // MAX_HEADER_LIST_SIZE
            ],
            initial_connection_window_update: Some(15_663_105),
            pseudo_header_order: [
                PseudoHeader::Method,
                PseudoHeader::Authority,
                PseudoHeader::Scheme,
                PseudoHeader::Path,
            ],
            max_frame_size: 16384,
        }
    }

    /// Firefox-like HTTP/2 SETTINGS and `m,p,a,s` pseudo-header order.
    pub fn firefox() -> Self {
        Self {
            initial_settings: vec![
                (0x1, 65536),
                (0x4, 131072),
                (0x5, 16384),
            ],
            initial_connection_window_update: Some(12_517_377),
            pseudo_header_order: [
                PseudoHeader::Method,
                PseudoHeader::Path,
                PseudoHeader::Authority,
                PseudoHeader::Scheme,
            ],
            max_frame_size: 16384,
        }
    }

    /// Safari-like HTTP/2 SETTINGS and `m,s,p,a` pseudo-header order.
    pub fn safari() -> Self {
        Self {
            initial_settings: vec![
                (0x2, 0),
                (0x3, 100),
                (0x4, 2097152),
            ],
            initial_connection_window_update: Some(10_485_760),
            pseudo_header_order: [
                PseudoHeader::Method,
                PseudoHeader::Scheme,
                PseudoHeader::Path,
                PseudoHeader::Authority,
            ],
            max_frame_size: 16384,
        }
    }
}

/// Low-level HTTP/3 wire profile controlling initial control-stream `SETTINGS`,
/// QPACK table limits, and QUIC DATAGRAM advertisement (RFC 9114 / RFC 9297).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Http3Profile {
    /// Ordered `(setting_id, value)` pairs sent on the unidirectional HTTP/3 control stream.
    pub initial_settings: Vec<(u64, u64)>,
    /// Enable RFC 9221 / RFC 9297 QUIC DATAGRAM transport extension.
    pub enable_datagrams: bool,
    /// Optional GREASE setting/frame injection for browser-like HTTP/3 fingerprinting.
    pub send_grease_setting: bool,
}

impl Default for Http3Profile {
    fn default() -> Self {
        Self {
            initial_settings: vec![
                (0x01, 0),      // SETTINGS_QPACK_MAX_TABLE_CAPACITY (static-only zero blocking)
                (0x06, 262144), // SETTINGS_MAX_FIELD_SECTION_SIZE
                (0x07, 0),      // SETTINGS_QPACK_BLOCKED_STREAMS
                (0x33, 1),      // SETTINGS_H3_DATAGRAM
            ],
            enable_datagrams: true,
            send_grease_setting: false,
        }
    }
}

impl Http3Profile {
    pub fn chrome() -> Self {
        Self {
            initial_settings: vec![
                (0x01, 0),
                (0x06, 262144),
                (0x07, 0),
                (0x33, 1),
            ],
            enable_datagrams: true,
            send_grease_setting: true,
        }
    }

    pub fn firefox() -> Self {
        Self {
            initial_settings: vec![
                (0x01, 0),
                (0x06, 65536),
                (0x07, 0),
                (0x33, 1),
            ],
            enable_datagrams: true,
            send_grease_setting: false,
        }
    }

    pub fn safari() -> Self {
        Self {
            initial_settings: vec![
                (0x06, 131072),
                (0x33, 1),
            ],
            enable_datagrams: true,
            send_grease_setting: true,
        }
    }
}

/// Composite browser fingerprint profile (TLS + HTTP/2 SETTINGS + HTTP/3 SETTINGS + default header ordering).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientFingerprintProfile {
    pub name: String,
    pub tls: TlsProfile,
    #[serde(default)]
    pub http2: Http2Profile,
    #[serde(default)]
    pub http3: Http3Profile,
    pub default_header_order: Vec<String>,
}

impl ClientFingerprintProfile {
    /// Built-in Chrome composite browser fingerprint (TLS + HTTP/2 + HTTP/3 + header order).
    pub fn chrome() -> Self {
        Self {
            name: "chrome".into(),
            tls: TlsProfile::chrome(),
            http2: Http2Profile::chrome(),
            http3: Http3Profile::chrome(),
            default_header_order: vec![
                "host".into(),
                "sec-ch-ua".into(),
                "sec-ch-ua-mobile".into(),
                "sec-ch-ua-platform".into(),
                "upgrade-insecure-requests".into(),
                "user-agent".into(),
                "accept".into(),
                "sec-fetch-site".into(),
                "sec-fetch-mode".into(),
                "sec-fetch-user".into(),
                "sec-fetch-dest".into(),
                "accept-encoding".into(),
                "accept-language".into(),
                "cookie".into(),
            ],
        }
    }

    /// Built-in Firefox composite browser fingerprint (TLS + HTTP/2 + HTTP/3 + header order).
    pub fn firefox() -> Self {
        Self {
            name: "firefox".into(),
            tls: TlsProfile::firefox(),
            http2: Http2Profile::firefox(),
            http3: Http3Profile::firefox(),
            default_header_order: vec![
                "host".into(),
                "user-agent".into(),
                "accept".into(),
                "accept-language".into(),
                "accept-encoding".into(),
                "referer".into(),
                "cookie".into(),
                "upgrade-insecure-requests".into(),
                "sec-fetch-dest".into(),
                "sec-fetch-mode".into(),
                "sec-fetch-site".into(),
            ],
        }
    }

    /// Built-in Safari composite browser fingerprint (TLS + HTTP/2 + HTTP/3 + header order).
    pub fn safari() -> Self {
        Self {
            name: "safari".into(),
            tls: TlsProfile::safari(),
            http2: Http2Profile::safari(),
            http3: Http3Profile::safari(),
            default_header_order: vec![
                "host".into(),
                "accept".into(),
                "sec-fetch-site".into(),
                "cookie".into(),
                "sec-fetch-dest".into(),
                "accept-language".into(),
                "sec-fetch-mode".into(),
                "user-agent".into(),
                "accept-encoding".into(),
            ],
        }
    }

    /// Resolve a named browser preset (`chrome`, `firefox`, `safari`), case-insensitive.
    pub fn from_preset(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "chrome" | "chromium" => Some(Self::chrome()),
            "firefox" => Some(Self::firefox()),
            "safari" => Some(Self::safari()),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ProxyConfig {
    HttpConnect {
        host: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
    },
    Socks5 {
        host: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
    },
}

/// Low-level TCP/UDP socket tuning applied via `socket2`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocketOptions {
    pub tcp_nodelay: bool,
    /// Linux `TCP_CORK` hint during staged writes (ignored on non-Linux).
    pub tcp_cork_on_stage: bool,
    pub local_bind_addr: Option<SocketAddr>,
    pub send_buffer_size: Option<usize>,
    pub recv_buffer_size: Option<usize>,
    pub keepalive: Option<Duration>,
}

impl Default for SocketOptions {
    fn default() -> Self {
        Self {
            tcp_nodelay: true,
            tcp_cork_on_stage: false,
            local_bind_addr: None,
            send_buffer_size: None,
            recv_buffer_size: None,
            keepalive: Some(Duration::from_secs(30)),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequestOptions {
    #[serde(default)]
    pub protocol: Option<ProtocolPreference>,
    #[serde(default)]
    pub timeouts: TimeoutConfig,
    #[serde(default)]
    pub redirects: RedirectPolicy,
    #[serde(default)]
    pub tls_profile: Option<TlsProfile>,
    #[serde(default)]
    pub client_fingerprint: Option<ClientFingerprintProfile>,
    #[serde(default)]
    pub proxy: Option<ProxyConfig>,
    #[serde(default)]
    pub socket_opts: SocketOptions,
    #[serde(default)]
    pub capture_raw_wire: bool,
    #[serde(default)]
    pub max_response_body_bytes: Option<usize>,
    /// Hard streaming decompression limit (default 16 MiB).
    #[serde(default)]
    pub max_decoded_body_bytes: Option<usize>,
    #[serde(default)]
    pub session_slot: Option<String>,
    #[serde(default)]
    pub safety_class: SafetyClass,
    #[serde(default)]
    pub baseline_key: Option<String>,
    #[serde(default)]
    pub expected_delay: Option<Duration>,
    #[serde(default)]
    pub exclude_from_drift: bool,
}

impl Default for RequestOptions {
    fn default() -> Self {
        Self {
            protocol: None,
            timeouts: TimeoutConfig::default(),
            redirects: RedirectPolicy::FollowNone,
            tls_profile: None,
            client_fingerprint: None,
            proxy: None,
            socket_opts: SocketOptions::default(),
            capture_raw_wire: false,
            max_response_body_bytes: None,
            max_decoded_body_bytes: None,
            session_slot: None,
            safety_class: SafetyClass::Safe,
            baseline_key: None,
            expected_delay: None,
            exclude_from_drift: false,
        }
    }
}

impl RequestOptions {
    pub fn raw_capture() -> Self {
        Self {
            capture_raw_wire: true,
            ..Self::default()
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequestPlan {
    pub target: Target,
    pub request: WireRequest,
    #[serde(default)]
    pub derived_fields: Vec<DerivedField>,
    #[serde(default)]
    pub options: RequestOptions,
    #[serde(default)]
    pub attribution: Attribution,
}

impl RequestPlan {
    pub fn new(target: Target, request: WireRequest) -> Self {
        Self {
            target,
            request,
            derived_fields: Vec::new(),
            options: RequestOptions::default(),
            attribution: Attribution::default(),
        }
    }

    pub fn from_url(url: &str) -> Result<Self, EngineError> {
        let (target, req_target) = Target::from_url(url)?;
        Ok(Self::new(target, WireRequest::get(req_target)))
    }

    pub fn with_options(mut self, options: RequestOptions) -> Self {
        self.options = options;
        self
    }

    pub fn with_attribution(mut self, attribution: Attribution) -> Self {
        self.attribution = attribution;
        self
    }

    pub fn with_derived_fields(mut self, derived_fields: Vec<DerivedField>) -> Self {
        self.derived_fields = derived_fields;
        self
    }

    pub fn with_tag(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.attribution.extra.insert(key.into(), value.into());
        self
    }

    /// The address that this request goes to, for the scope check and to resolve redirects.
    pub fn effective_url(&self) -> String {
        self.target.url_of(&self.request)
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ConnectOptions {
    pub timeouts: TimeoutConfig,
    pub tls_profile: Option<TlsProfile>,
    pub http2_profile: Option<Http2Profile>,
    #[serde(default)]
    pub http3_profile: Option<Http3Profile>,
    pub proxy: Option<ProxyConfig>,
    pub socket_opts: SocketOptions,
}

/// Strategy controlling how a `RequestBatch` gate dispatches queued requests.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "strategy", rename_all = "snake_case")]
pub enum SyncStrategy {
    Concurrent {
        max_in_flight: usize,
    },
    /// HTTP/1.1 Last-Byte Sync: pre-send all bytes except `tail_bytes` across N sockets,
    /// wait at barrier, then flush tails simultaneously.
    Http1LastByteSync {
        tail_bytes: usize,
        warmup_connections: bool,
        disable_nagle_on_flush: bool,
        inter_stage_delay: Duration,
    },
    /// HTTP/2 Single-Packet Release (implemented in Milestone 2).
    Http2SinglePacket {
        warm_ping: bool,
        use_tcp_cork: bool,
        final_frame_split_bytes: usize,
    },
    /// Placeholder for HTTP/3 QUIC coalesced burst release (Milestone 5).
    Http3Burst,
    /// Deterministic timing/pacing schedule.
    Paced {
        interval: Duration,
        jitter: Duration,
        interleave: bool,
    },
}

impl SyncStrategy {
    pub fn h1_last_byte_sync() -> Self {
        Self::Http1LastByteSync {
            tail_bytes: 1,
            warmup_connections: true,
            disable_nagle_on_flush: true,
            inter_stage_delay: Duration::from_millis(5),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchPrepareReport {
    pub batch_id: BatchId,
    pub staged_count: usize,
    pub prepare_duration: Duration,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BatchResult {
    pub batch_id: BatchId,
    pub strategy: SyncStrategy,
    pub exchanges: Vec<ExchangeRecord>,
    /// Spread between earliest and latest `last_byte_sent_mono_ns` across items.
    pub send_spread: Duration,
    /// Spread between earliest and latest `first_byte_recv_mono_ns` across items.
    pub ttfb_spread: Option<Duration>,
}

/// Pre-send scope allowlist, excludes, and `SafetyClass` guardrail.
#[derive(Clone, Debug)]
pub struct ScopeGuardrail {
    allowlist: Vec<Regex>,
    excludes: Vec<Regex>,
    max_safety_class: SafetyClass,
    /// A wider limit that also applies.
    outer: Option<Arc<ScopeGuardrail>>,
    budget: Option<Arc<RequestBudget>>,
}

impl Default for ScopeGuardrail {
    fn default() -> Self {
        Self {
            allowlist: Vec::new(),
            excludes: Vec::new(),
            max_safety_class: SafetyClass::ExternalSideEffect,
            outer: None,
            budget: None,
        }
    }
}

/// Counts the requests of a job where they go out, and refuses those beyond its limit.
#[derive(Debug, Default)]
pub struct RequestBudget {
    most: Option<u64>,
    sent: Mutex<u64>,
    refused: AtomicBool,
}

impl RequestBudget {
    pub fn new(most: Option<u64>) -> Self {
        Self { most, ..Self::default() }
    }

    pub fn sent(&self) -> u64 {
        *self.sent.lock().unwrap()
    }

    /// The limit, once a request was refused because of it.
    pub fn exhausted(&self) -> Option<u64> {
        self.most.filter(|_| self.refused.load(Ordering::SeqCst))
    }

    /// Counts `n` requests that go out together, or refuses all of them.
    fn spend(&self, n: u64) -> Result<(), EngineError> {
        let mut sent = self.sent.lock().unwrap();
        if let Some(most) = self.most.filter(|most| n > most.saturating_sub(*sent)) {
            self.refused.store(true, Ordering::SeqCst);
            return Err(EngineError::RequestLimit(most));
        }
        *sent += n;
        Ok(())
    }
}

impl ScopeGuardrail {
    pub fn new(
        allowlist_patterns: &[String],
        exclude_patterns: &[String],
        max_safety_class: SafetyClass,
    ) -> Result<Self, EngineError> {
        let allowlist = allowlist_patterns
            .iter()
            .map(|p| Regex::new(p).map_err(|e| EngineError::InvalidTarget(format!("bad allowlist regex '{p}': {e}"))))
            .collect::<Result<Vec<_>, _>>()?;
        let excludes = exclude_patterns
            .iter()
            .map(|p| Regex::new(p).map_err(|e| EngineError::InvalidTarget(format!("bad exclude regex '{p}': {e}"))))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            allowlist,
            excludes,
            max_safety_class,
            outer: None,
            budget: None,
        })
    }

    /// The same limit, which also counts what is sent.
    pub fn with_budget(self, budget: Arc<RequestBudget>) -> Self {
        Self { budget: Some(budget), ..self }
    }

    /// The limit of the job, once a request was refused because of it.
    pub fn request_limit_reached(&self) -> Option<u64> {
        let own = self.budget.as_ref().and_then(|b| b.exhausted());
        own.or_else(|| self.outer.as_ref().and_then(|o| o.request_limit_reached()))
    }

    /// Has to be called right before `n` requests are sent, after everything else that could refuse them.
    pub fn spend(&self, n: u64) -> Result<(), EngineError> {
        if let Some(budget) = &self.budget {
            budget.spend(n)?;
        }
        self.outer.as_ref().map_or(Ok(()), |o| o.spend(n))
    }

    /// This limit, for something that is also held to `outer`.
    pub fn within(self, outer: ScopeGuardrail) -> Self {
        let outer = match self.outer {
            Some(own) => Arc::unwrap_or_clone(own).within(outer),
            None => outer,
        };
        Self { outer: Some(Arc::new(outer)), ..self }
    }

    pub fn check_url_and_safety(
        &self,
        url: &str,
        safety_class: SafetyClass,
    ) -> Result<(), EngineError> {
        if safety_class > self.max_safety_class {
            return Err(EngineError::SafetyClassExceeded {
                actual: safety_class,
                max_allowed: self.max_safety_class,
            });
        }
        if !self.allowlist.is_empty() && !self.allowlist.iter().any(|re| re.is_match(url)) {
            return Err(EngineError::ScopeBlocked {
                target: url.to_string(),
                reason: "URL did not match scope_allowlist".into(),
            });
        }
        if let Some(re) = self.excludes.iter().find(|re| re.is_match(url)) {
            return Err(EngineError::ScopeBlocked {
                target: url.to_string(),
                reason: format!("URL matched scope_excludes pattern '{}'", re.as_str()),
            });
        }
        self.outer.as_ref().map_or(Ok(()), |o| o.check_url_and_safety(url, safety_class))
    }
}
