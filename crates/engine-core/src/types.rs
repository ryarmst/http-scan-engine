use std::collections::BTreeMap;
use std::net::SocketAddr;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use ulid::Ulid;
use url::Url;

use crate::{EngineError, WireRequest};

macro_rules! define_id {
    ($name:ident, $prefix:literal) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub Ulid);

        impl $name {
            pub fn new() -> Self {
                Self(Ulid::new())
            }

            pub fn prefixed(&self) -> String {
                format!("{}_{}", $prefix, self.0)
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        /// Written with its prefix, as everywhere else in the API.
        impl Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }

        /// Read with or without its prefix. Records from before had none.
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                String::deserialize(d)?.parse().map_err(serde::de::Error::custom)
            }
        }

        impl std::str::FromStr for $name {
            type Err = EngineError;
            fn from_str(s: &str) -> Result<Self, EngineError> {
                let bare = s.strip_prefix(concat!($prefix, "_")).unwrap_or(s);
                Ulid::from_string(bare)
                    .map(Self)
                    .map_err(|_| EngineError::InvalidTarget(format!("not a valid ID: {s}")))
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{}_{}", $prefix, self.0)
            }
        }
    };
}

define_id!(ExchangeId, "ex");
define_id!(JobId, "job");
define_id!(BatchId, "bat");
define_id!(BatchItemId, "item");
define_id!(ConnectionId, "conn");

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scheme {
    Http,
    Https,
}

impl Scheme {
    pub fn default_port(self) -> u16 {
        match self {
            Scheme::Http => 80,
            Scheme::Https => 443,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Scheme::Http => "http",
            Scheme::Https => "https",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Protocol {
    #[serde(rename = "http/1.0")]
    Http1_0,
    #[serde(rename = "http/1.1")]
    Http1_1,
    #[serde(rename = "http/2")]
    Http2,
    #[serde(rename = "http/3")]
    Http3,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Http1_0 => "HTTP/1.0",
            Protocol::Http1_1 => "HTTP/1.1",
            Protocol::Http2 => "HTTP/2",
            Protocol::Http3 => "HTTP/3",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolPreference {
    /// Negotiate via ALPN (prefer H2 over H1.1 once H2 is enabled; H1.1 in Milestone 1).
    #[default]
    Auto,
    Http1Only,
    Http2Only,
    /// Clear-text HTTP/2 with prior knowledge (h2c).
    Http2PriorKnowledge,
    /// Placeholder for future QUIC/HTTP/3 implementation.
    Http3Only,
}

/// Target routing metadata decoupled from HTTP `Host` / `:authority` headers.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Target {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    /// Pin TCP/UDP destination IP without altering Host or SNI.
    #[serde(default)]
    pub resolve_override: Option<SocketAddr>,
    /// Override TLS SNI independently of `host` and `Host` header.
    #[serde(default)]
    pub sni_override: Option<String>,
    #[serde(default)]
    pub protocol: ProtocolPreference,
}

impl Target {
    pub fn http(host: impl Into<String>, port: u16) -> Self {
        Self {
            scheme: Scheme::Http,
            host: host.into(),
            port,
            resolve_override: None,
            sni_override: None,
            protocol: ProtocolPreference::Auto,
        }
    }

    pub fn https(host: impl Into<String>, port: u16) -> Self {
        Self {
            scheme: Scheme::Https,
            host: host.into(),
            port,
            resolve_override: None,
            sni_override: None,
            protocol: ProtocolPreference::Auto,
        }
    }

    /// Parse a full URL into `(Target, request_target_bytes)`.
    pub fn from_url(raw: &str) -> Result<(Self, Bytes), EngineError> {
        let parsed = Url::parse(raw).map_err(|e| EngineError::InvalidTarget(e.to_string()))?;
        let scheme = match parsed.scheme() {
            "http" => Scheme::Http,
            "https" => Scheme::Https,
            other => {
                return Err(EngineError::InvalidTarget(format!(
                    "unsupported URL scheme: {other}"
                )))
            }
        };
        let host = parsed
            .host_str()
            .ok_or_else(|| EngineError::InvalidTarget("URL missing host".into()))?
            .to_string();
        let port = parsed.port_or_known_default().unwrap_or(scheme.default_port());

        let mut request_target = parsed.path().to_string();
        if request_target.is_empty() {
            request_target.push('/');
        }
        if let Some(q) = parsed.query() {
            request_target.push('?');
            request_target.push_str(q);
        }

        let target = Self {
            scheme,
            host,
            port,
            resolve_override: None,
            sni_override: None,
            protocol: ProtocolPreference::Auto,
        };
        Ok((target, Bytes::from(request_target)))
    }

    pub fn with_resolve_override(mut self, addr: SocketAddr) -> Self {
        self.resolve_override = Some(addr);
        self
    }

    pub fn with_sni_override(mut self, sni: impl Into<String>) -> Self {
        self.sni_override = Some(sni.into());
        self
    }

    pub fn with_protocol(mut self, protocol: ProtocolPreference) -> Self {
        self.protocol = protocol;
        self
    }

    /// Value suitable for an HTTP `Host` header (omits default port).
    pub fn host_header_value(&self) -> String {
        if self.port == self.scheme.default_port() {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Effective SNI hostname for TLS handshakes.
    pub fn effective_sni(&self) -> &str {
        self.sni_override.as_deref().unwrap_or(&self.host)
    }

    /// Full origin URL (`scheme://host[:port]`).
    pub fn origin_url(&self) -> String {
        format!("{}://{}", self.scheme.as_str(), self.host_header_value())
    }

    /// The address of a request that goes to this target. If its request line holds a full URL,
    /// only the path counts, because the engine connects to this target anyway.
    pub fn url_of(&self, request: &WireRequest) -> String {
        let line = String::from_utf8_lossy(request.target_bytes().unwrap_or(b"/"));
        let full = ["http://", "https://"]
            .iter()
            .find(|s| line.get(..s.len()).is_some_and(|l| l.eq_ignore_ascii_case(s)));
        let path = match full {
            Some(scheme) => {
                let rest = &line[scheme.len()..];
                &rest[rest.find(['/', '?', '#']).unwrap_or(rest.len())..]
            }
            None => &line,
        };
        let slash = if path.starts_with('/') { "" } else { "/" };
        format!("{}{slash}{path}", self.origin_url())
    }
}

/// WASMS ADR 0017 safety classification enforced as defense-in-depth.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SafetyClass {
    #[default]
    Safe = 0,
    StateChanging = 1,
    Destructive = 2,
    ExternalSideEffect = 3,
}

/// Typed provenance carried untouched from RequestPlan -> ExchangeRecord -> Sinks & HAR export.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attribution {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interaction_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_observation_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub context_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_case_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_set_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_index: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_hash: Option<String>,
    #[serde(default)]
    pub is_baseline: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, String>,
}

/// Unified assertion grammar matching WASMS Criteria (`simple`, `regex`, `jsonpath`, `xpath`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CriterionKind {
    #[default]
    Simple,
    Regex,
    JsonPath,
    XPath,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Criterion {
    #[serde(default, rename = "type")]
    pub kind: CriterionKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
    pub condition: String,
}

/// Non-fatal RFC deviations observed when parsing a server response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ParseAnomaly {
    MalformedStatusLine { raw: String },
    NonStandardLineEnding { detail: String },
    DuplicateContentLength { values: Vec<String> },
    ConflictingTransferEncodingAndContentLength,
    InvalidChunkedEncoding { detail: String },
    PrematureEof { expected_bytes: Option<u64>, received_bytes: u64 },
    DecompressionFailed { encoding: String, detail: String },
    DecompressionLimitExceeded { limit_bytes: usize },
    HeaderParseWarning { detail: String },
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsMetadata {
    pub version: Option<String>,
    pub cipher_suite: Option<String>,
    pub alpn: Option<String>,
    pub sni: Option<String>,
    pub peer_cert_sha256: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionMetadata {
    pub connection_id: ConnectionId,
    pub reused: bool,
    pub protocol: Protocol,
    pub local_addr: Option<SocketAddr>,
    pub remote_addr: Option<SocketAddr>,
    pub tls: Option<TlsMetadata>,
    pub stream_id: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TriggerHit {
    pub rule_id: String,
    pub action: String,
    pub detail: Option<String>,
}
