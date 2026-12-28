use base64::Engine as _;
use bytes::{BufMut, Bytes, BytesMut};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::{
    Attribution, ConnectionMetadata, EngineError, ExchangeError, ExchangeId, ExchangeMetrics,
    JobId, ParseAnomaly, Protocol, Target, TriggerHit, BatchId,
};

/// Serde helper that encodes `Bytes` as plain UTF-8 when valid, or tagged base64 when binary.
pub mod serde_bytes_flex {
    use super::*;

    #[derive(Serialize, Deserialize)]
    #[serde(untagged)]
    enum FlexBytes {
        Text(String),
        Binary { base64: String },
    }

    pub fn serialize<S>(bytes: &Bytes, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match std::str::from_utf8(bytes) {
            Ok(s) => serializer.serialize_str(s),
            Err(_) => {
                let encoded = base64::engine::general_purpose::STANDARD.encode(bytes);
                FlexBytes::Binary { base64: encoded }.serialize(serializer)
            }
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Bytes, D::Error>
    where
        D: Deserializer<'de>,
    {
        match FlexBytes::deserialize(deserializer)? {
            FlexBytes::Text(s) => Ok(Bytes::from(s)),
            FlexBytes::Binary { base64 } => base64::engine::general_purpose::STANDARD
                .decode(&base64)
                .map(Bytes::from)
                .map_err(serde::de::Error::custom),
        }
    }
}

pub mod serde_opt_bytes_flex {
    use super::*;

    pub fn serialize<S>(opt: &Option<Bytes>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match opt {
            Some(b) => serde_bytes_flex::serialize(b, serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<Bytes>, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum OptFlex {
            Text(String),
            Binary { base64: String },
        }

        let opt = Option::<OptFlex>::deserialize(deserializer)?;
        match opt {
            None => Ok(None),
            Some(OptFlex::Text(s)) => Ok(Some(Bytes::from(s))),
            Some(OptFlex::Binary { base64 }) => base64::engine::general_purpose::STANDARD
                .decode(&base64)
                .map(|v| Some(Bytes::from(v)))
                .map_err(serde::de::Error::custom),
        }
    }
}

/// Ordered, non-normalized wire header pair preserving exact bytes, case, whitespace, and duplicates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawHeader {
    #[serde(with = "serde_bytes_flex")]
    pub name: Bytes,
    #[serde(with = "serde_bytes_flex")]
    pub value: Bytes,
}

impl RawHeader {
    pub fn new(name: impl Into<Bytes>, value: impl Into<Bytes>) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
        }
    }

    pub fn name_eq_ignore_ascii_case(&self, other: &[u8]) -> bool {
        self.name.eq_ignore_ascii_case(other)
    }

    pub fn value_str_lossy(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.value)
    }
}

/// Controls which automatic RFC fixups are applied during wire serialization.
/// Defaults to standard fixups for `Structured`; always bypassed for `RawBytes` / `RawFrames`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixupPolicy {
    pub update_content_length: bool,
    pub inject_host_if_missing: bool,
    pub normalize_crlf: bool,
    pub h2_lowercase_headers: bool,
}

impl FixupPolicy {
    pub fn standard() -> Self {
        Self {
            update_content_length: true,
            inject_host_if_missing: true,
            normalize_crlf: true,
            h2_lowercase_headers: true,
        }
    }

    /// Disable every automatic mutation — emit structured fields verbatim.
    pub fn verbatim() -> Self {
        Self {
            update_content_length: false,
            inject_host_if_missing: false,
            normalize_crlf: false,
            h2_lowercase_headers: false,
        }
    }
}

impl Default for FixupPolicy {
    fn default() -> Self {
        Self::standard()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HpackField {
    #[serde(with = "serde_bytes_flex")]
    pub name: Bytes,
    #[serde(with = "serde_bytes_flex")]
    pub value: Bytes,
    #[serde(default)]
    pub never_index: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HpackEncodingPolicy {
    #[default]
    Standard,
    LiteralWithoutIndexing,
    LiteralNeverIndexed,
    NoHuffman,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RawFramePayload {
    Opaque {
        #[serde(with = "serde_bytes_flex")]
        bytes: Bytes,
    },
    Headers {
        fields: Vec<HpackField>,
        #[serde(default)]
        encoding: HpackEncodingPolicy,
    },
    Data {
        #[serde(with = "serde_bytes_flex")]
        bytes: Bytes,
    },
    Settings {
        entries: Vec<(u16, u32)>,
    },
    WindowUpdate {
        increment: u32,
    },
    Ping {
        opaque: [u8; 8],
    },
    RstStream {
        error_code: u32,
    },
    GoAway {
        last_stream_id: u32,
        error_code: u32,
        #[serde(with = "serde_bytes_flex")]
        debug_data: Bytes,
    },
}

/// Explicit binary frame for low-level HTTP/2 (or future HTTP/3) wire manipulation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawFrame {
    pub frame_type: u8,
    pub flags: u8,
    /// `None` lets the connection assign the next client stream ID automatically.
    pub stream_id: Option<u32>,
    pub payload: RawFramePayload,
}

/// Flexible request representation supporting both structured and raw/non-RFC forms.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum WireRequest {
    Structured {
        #[serde(with = "serde_bytes_flex")]
        method: Bytes,
        #[serde(with = "serde_bytes_flex")]
        target: Bytes,
        #[serde(with = "serde_bytes_flex")]
        version: Bytes,
        headers: Vec<RawHeader>,
        #[serde(with = "serde_bytes_flex")]
        body: Bytes,
        #[serde(default)]
        fixups: FixupPolicy,
    },
    RawBytes {
        #[serde(with = "serde_bytes_flex")]
        bytes: Bytes,
    },
    RawFrames {
        frames: Vec<RawFrame>,
    },
}

impl WireRequest {
    pub fn method(method: impl Into<Bytes>, target: impl Into<Bytes>) -> Self {
        Self::Structured {
            method: method.into(),
            target: target.into(),
            version: Bytes::from_static(b"HTTP/1.1"),
            headers: Vec::new(),
            body: Bytes::new(),
            fixups: FixupPolicy::standard(),
        }
    }

    pub fn get(target: impl Into<Bytes>) -> Self {
        Self::method(Bytes::from_static(b"GET"), target)
    }

    pub fn post(target: impl Into<Bytes>) -> Self {
        Self::method(Bytes::from_static(b"POST"), target)
    }

    pub fn put(target: impl Into<Bytes>) -> Self {
        Self::method(Bytes::from_static(b"PUT"), target)
    }

    pub fn delete(target: impl Into<Bytes>) -> Self {
        Self::method(Bytes::from_static(b"DELETE"), target)
    }

    pub fn head(target: impl Into<Bytes>) -> Self {
        Self::method(Bytes::from_static(b"HEAD"), target)
    }

    pub fn raw(bytes: impl Into<Bytes>) -> Self {
        Self::RawBytes {
            bytes: bytes.into(),
        }
    }

    pub fn frames(frames: Vec<RawFrame>) -> Self {
        Self::RawFrames { frames }
    }

    /// Append a header (preserves duplicates and exact casing/order).
    pub fn with_header(mut self, name: impl Into<Bytes>, value: impl Into<Bytes>) -> Self {
        if let Self::Structured { headers, .. } = &mut self {
            headers.push(RawHeader::new(name, value));
        }
        self
    }

    /// Replace all existing occurrences of `name` (ASCII case-insensitive) or append if absent.
    pub fn with_replaced_header(mut self, name: impl Into<Bytes>, value: impl Into<Bytes>) -> Self {
        let name = name.into();
        let value = value.into();
        if let Self::Structured { headers, .. } = &mut self {
            let mut replaced = false;
            headers.retain_mut(|h| {
                if h.name_eq_ignore_ascii_case(&name) {
                    if !replaced {
                        h.name = name.clone();
                        h.value = value.clone();
                        replaced = true;
                        true
                    } else {
                        false
                    }
                } else {
                    true
                }
            });
            if !replaced {
                headers.push(RawHeader::new(name, value));
            }
        }
        self
    }

    /// Reorder headers to match a `ClientFingerprintProfile::default_header_order` (ASCII
    /// case-insensitive, stable for duplicates and unlisted headers). No-op for `RawBytes`,
    /// `RawFrames`, empty order lists, or requests with `FixupPolicy::verbatim()`.
    pub fn apply_header_order(&mut self, order: &[String]) {
        if order.is_empty() {
            return;
        }
        if let Self::Structured {
            headers, fixups, ..
        } = self
        {
            if !fixups.update_content_length
                && !fixups.inject_host_if_missing
                && !fixups.normalize_crlf
            {
                // Verbatim mode: preserve caller's exact header order.
                return;
            }
            headers.sort_by_key(|h| {
                order
                    .iter()
                    .position(|name| h.name.eq_ignore_ascii_case(name.as_bytes()))
                    .unwrap_or(usize::MAX)
            });
        }
    }

    pub fn without_header(mut self, name: &[u8]) -> Self {
        if let Self::Structured { headers, .. } = &mut self {
            headers.retain(|h| !h.name_eq_ignore_ascii_case(name));
        }
        self
    }

    pub fn with_body(mut self, body: impl Into<Bytes>) -> Self {
        if let Self::Structured { body: b, .. } = &mut self {
            *b = body.into();
        }
        self
    }

    pub fn with_version(mut self, version: impl Into<Bytes>) -> Self {
        if let Self::Structured { version: v, .. } = &mut self {
            *v = version.into();
        }
        self
    }

    pub fn with_fixups(mut self, fixups: FixupPolicy) -> Self {
        if let Self::Structured { fixups: f, .. } = &mut self {
            *f = fixups;
        }
        self
    }

    /// Extract the HTTP method bytes if known (works for `Structured` and standard `RawBytes`).
    pub fn method_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Structured { method, .. } => Some(method),
            Self::RawBytes { bytes } => bytes.split(|&b| b == b' ' || b == b'\r' || b == b'\n').next(),
            Self::RawFrames { .. } => None,
        }
    }

    /// Whether sending this twice does no harm: `GET`, `HEAD` or `OPTIONS` without a body. Raw
    /// requests don't count, because they can hold a second request.
    pub fn is_repeatable(&self) -> bool {
        matches!(self, Self::Structured { method, body, .. }
            if body.is_empty() && matches!(&method[..], b"GET" | b"HEAD" | b"OPTIONS"))
    }

    /// Extract the request target bytes if known.
    pub fn target_bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Structured { target, .. } => Some(target),
            Self::RawBytes { bytes } => {
                let first_line = bytes.split(|&b| b == b'\n').next()?;
                let mut parts = first_line.split(|&b| b == b' ');
                let _method = parts.next()?;
                parts.next()
            }
            Self::RawFrames { .. } => None,
        }
    }

    /// True if this request uses the `HEAD` method (meaning responses carry no body bytes).
    pub fn is_head(&self) -> bool {
        self.method_bytes()
            .map(|m| m.eq_ignore_ascii_case(b"HEAD"))
            .unwrap_or(false)
    }

    /// Serialize to exact HTTP/1.x wire bytes respecting `FixupPolicy`.
    pub fn to_h1_bytes(&self, target: &Target) -> Result<Bytes, EngineError> {
        match self {
            Self::RawBytes { bytes } => Ok(bytes.clone()),
            Self::RawFrames { .. } => Err(EngineError::Serialization(
                "cannot serialize RawFrames directly to HTTP/1.x bytes".into(),
            )),
            Self::Structured {
                method,
                target: req_target,
                version,
                headers,
                body,
                fixups,
            } => {
                let mut out = BytesMut::with_capacity(256 + body.len());
                out.put_slice(method);
                out.put_slice(b" ");
                out.put_slice(req_target);
                out.put_slice(b" ");
                out.put_slice(version);
                out.put_slice(b"\r\n");

                let has_host = headers
                    .iter()
                    .any(|h| h.name_eq_ignore_ascii_case(b"host"));
                let has_transfer_encoding = headers
                    .iter()
                    .any(|h| h.name_eq_ignore_ascii_case(b"transfer-encoding"));
                let has_content_length = headers
                    .iter()
                    .any(|h| h.name_eq_ignore_ascii_case(b"content-length"));

                if !has_host && fixups.inject_host_if_missing {
                    out.put_slice(b"Host: ");
                    out.put_slice(target.host_header_value().as_bytes());
                    out.put_slice(b"\r\n");
                }

                let mut cl_written = false;
                for h in headers {
                    if fixups.update_content_length
                        && !has_transfer_encoding
                        && h.name_eq_ignore_ascii_case(b"content-length")
                    {
                        if !cl_written {
                            out.put_slice(&h.name);
                            out.put_slice(b": ");
                            out.put_slice(body.len().to_string().as_bytes());
                            out.put_slice(b"\r\n");
                            cl_written = true;
                        }
                        continue;
                    }
                    out.put_slice(&h.name);
                    out.put_slice(b": ");
                    if fixups.normalize_crlf {
                        for &b in &h.value {
                            if b != b'\r' && b != b'\n' {
                                out.put_u8(b);
                            }
                        }
                    } else {
                        out.put_slice(&h.value);
                    }
                    out.put_slice(b"\r\n");
                }

                if fixups.update_content_length
                    && !has_transfer_encoding
                    && !has_content_length
                    && !body.is_empty()
                {
                    out.put_slice(b"Content-Length: ");
                    out.put_slice(body.len().to_string().as_bytes());
                    out.put_slice(b"\r\n");
                }

                out.put_slice(b"\r\n");
                out.put_slice(body);
                Ok(out.freeze())
            }
        }
    }
}

/// Snapshot of what was actually transmitted over the wire.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SentRequest {
    pub request: WireRequest,
    #[serde(default, with = "serde_opt_bytes_flex")]
    pub raw_wire: Option<Bytes>,
    pub wire_bytes_len: u64,
    pub wire_sha256: [u8; 32],
}

impl SentRequest {
    pub fn from_wire(request: WireRequest, raw: &Bytes, keep_raw_wire: bool) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(raw);
        let wire_sha256: [u8; 32] = hasher.finalize().into();
        Self {
            request,
            raw_wire: if keep_raw_wire { Some(raw.clone()) } else { None },
            wire_bytes_len: raw.len() as u64,
            wire_sha256,
        }
    }
}

/// Non-lossy captured HTTP response.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireResponse {
    pub protocol: Protocol,
    pub status_code: Option<u16>,
    #[serde(with = "serde_bytes_flex")]
    pub raw_status_line: Bytes,
    pub headers: Vec<RawHeader>,
    /// Decoded body (capped per RetentionPolicy).
    #[serde(with = "serde_bytes_flex")]
    pub body: Bytes,
    pub trailers: Vec<RawHeader>,
    #[serde(default, with = "serde_opt_bytes_flex")]
    pub raw_wire: Option<Bytes>,
    pub anomalies: Vec<ParseAnomaly>,
}

impl WireResponse {
    pub fn header(&self, name: &[u8]) -> Option<&RawHeader> {
        self.headers.iter().find(|h| h.name_eq_ignore_ascii_case(name))
    }

    pub fn headers_named<'a>(&'a self, name: &'a [u8]) -> impl Iterator<Item = &'a RawHeader> {
        self.headers
            .iter()
            .filter(move |h| h.name_eq_ignore_ascii_case(name))
    }

    pub fn body_text_lossy(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.body)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppliedPayload {
    pub insertion_point_id: String,
    #[serde(with = "serde_bytes_flex")]
    pub payload: Bytes,
}

/// Complete, self-contained result of a single HTTP exchange.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExchangeRecord {
    pub exchange_id: ExchangeId,
    pub job_id: Option<JobId>,
    pub batch_id: Option<BatchId>,
    pub session_slot: Option<String>,
    pub sequence: u64,
    pub attribution: Attribution,
    pub applied_payloads: Vec<AppliedPayload>,

    pub target: Target,
    pub request: SentRequest,
    pub response: Option<WireResponse>,
    pub error: Option<ExchangeError>,
    /// A reused connection closed without a response, so the engine sent the request again. The
    /// server may have processed it twice. This only happens to requests that are safe to repeat.
    /// Also set if this happened to a request that was redirected to this one.
    #[serde(default)]
    pub resent: bool,

    pub connection: ConnectionMetadata,
    pub metrics: ExchangeMetrics,
    pub trigger_hits: Vec<TriggerHit>,
}
