use std::collections::BTreeSet;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{Protocol, RawHeader};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RawWireRetention {
    #[default]
    Never,
    MatchedOnly,
    Always,
}

/// Bounded retention policy aligned with WASMS ADR 0006 + decompression-bomb protection.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RetentionPolicy {
    pub max_request_body_bytes: usize,
    pub max_response_body_bytes: usize,
    /// Hard streaming decompression cap (halts decompression and records `DecompressionLimitExceeded`).
    pub max_decoded_body_bytes: usize,
    pub omit_binary_bodies: bool,
    pub store_raw_wire: RawWireRetention,
    pub preserve_pinned_full: bool,
    /// Keep of a request only its method, its path without the query, and the names of its headers, whatever else the
    /// policy says. For requests that contain passwords.
    #[serde(default)]
    pub omit_request_secrets: bool,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            max_request_body_bytes: 256 * 1024,
            max_response_body_bytes: 256 * 1024,
            max_decoded_body_bytes: 16 * 1024 * 1024,
            omit_binary_bodies: true,
            store_raw_wire: RawWireRetention::Never,
            preserve_pinned_full: true,
            omit_request_secrets: false,
        }
    }
}

impl RetentionPolicy {
    pub fn cap_bodies(max_bytes: usize) -> Self {
        Self {
            max_request_body_bytes: max_bytes,
            max_response_body_bytes: max_bytes,
            ..Self::default()
        }
    }
}

/// High-resolution split timings captured from monotonic transport timestamps.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TimingReport {
    pub started_at_utc: DateTime<Utc>,
    pub write_started_mono_ns: u64,
    pub last_byte_sent_mono_ns: u64,
    pub first_byte_recv_mono_ns: Option<u64>,
    pub completed_mono_ns: u64,

    pub queue_wait: Duration,
    pub dns: Option<Duration>,
    pub tcp_connect: Option<Duration>,
    pub tls_handshake: Option<Duration>,
    pub send: Duration,
    pub ttfb: Option<Duration>,
    pub headers_read: Option<Duration>,
    pub body_read: Option<Duration>,
    /// For a request that got no response: from the start of connecting or sending to the failure.
    pub total: Duration,
}

impl Default for TimingReport {
    fn default() -> Self {
        Self {
            started_at_utc: Utc::now(),
            write_started_mono_ns: 0,
            last_byte_sent_mono_ns: 0,
            first_byte_recv_mono_ns: None,
            completed_mono_ns: 0,
            queue_wait: Duration::ZERO,
            dns: None,
            tcp_connect: None,
            tls_handshake: None,
            send: Duration::ZERO,
            ttfb: None,
            headers_read: None,
            body_read: None,
            total: Duration::ZERO,
        }
    }
}

/// Rich, split per-exchange metrics computed once as bytes stream off the socket.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExchangeMetrics {
    pub status_code: Option<u16>,
    pub protocol: Protocol,
    pub connection_reused: bool,
    pub redirect_location: Option<String>,
    /// Why the engine didn't follow the redirect, although it was asked to.
    #[serde(default)]
    pub redirect_refused: Option<String>,
    pub content_type: Option<String>,
    pub content_encoding: Option<String>,

    pub timings: TimingReport,

    pub request_wire_bytes: u64,
    pub request_body_bytes: u64,
    pub response_wire_bytes: u64,
    pub response_header_bytes: u64,
    pub response_body_wire_bytes: u64,
    pub response_body_decoded_bytes: u64,

    pub response_header_count: u16,
    pub response_line_count: u64,
    pub response_word_count: u64,
    pub response_char_count: u64,

    pub body_sha256: [u8; 32],
    pub body_simhash: u64,
    pub header_names_hash: u64,
    pub structure_hash: Option<u64>,

    pub anomaly_count: u16,
    /// The stored response body is incomplete. The hashes and counts cover all of it.
    pub body_truncated: bool,
    /// The stored request body is incomplete. The request was sent in full.
    #[serde(default)]
    pub request_body_truncated: bool,
}

impl Default for ExchangeMetrics {
    fn default() -> Self {
        Self {
            status_code: None,
            protocol: Protocol::Http1_1,
            connection_reused: false,
            redirect_location: None,
            redirect_refused: None,
            content_type: None,
            content_encoding: None,
            timings: TimingReport::default(),
            request_wire_bytes: 0,
            request_body_bytes: 0,
            response_wire_bytes: 0,
            response_header_bytes: 0,
            response_body_wire_bytes: 0,
            response_body_decoded_bytes: 0,
            response_header_count: 0,
            response_line_count: 0,
            response_word_count: 0,
            response_char_count: 0,
            body_sha256: [0u8; 32],
            body_simhash: 0,
            header_names_hash: 0,
            structure_hash: None,
            anomaly_count: 0,
            body_truncated: false,
            request_body_truncated: false,
        }
    }
}

/// Streaming metrics calculator computing SHA-256, 64-bit SimHash, and line/word/char counts
/// in O(1) memory even if the stored body is truncated.
pub struct StreamingBodyMetrics {
    sha256: Sha256,
    decoded_bytes: u64,
    line_count: u64,
    word_count: u64,
    char_count: u64,
    in_word: bool,
    simhash_weights: [i32; 64],
    token_buf: Vec<u8>,
}

impl Default for StreamingBodyMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamingBodyMetrics {
    pub fn new() -> Self {
        Self {
            sha256: Sha256::new(),
            decoded_bytes: 0,
            line_count: 0,
            word_count: 0,
            char_count: 0,
            in_word: false,
            simhash_weights: [0i32; 64],
            token_buf: Vec::with_capacity(64),
        }
    }

    pub fn update(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        self.sha256.update(chunk);
        self.decoded_bytes += chunk.len() as u64;

        for &b in chunk {
            if b == b'\n' {
                self.line_count += 1;
            }
            // Count UTF-8 leading bytes as characters.
            if (b & 0b1100_0000) != 0b1000_0000 {
                self.char_count += 1;
            }
            let is_ws = b.is_ascii_whitespace();
            if is_ws {
                if self.in_word {
                    self.flush_token();
                    self.in_word = false;
                }
            } else {
                if !self.in_word {
                    self.word_count += 1;
                    self.in_word = true;
                }
                if self.token_buf.len() < 64 {
                    self.token_buf.push(b.to_ascii_lowercase());
                }
            }
        }
    }

    fn flush_token(&mut self) {
        if self.token_buf.is_empty() {
            return;
        }
        let h = fnv1a_64(&self.token_buf);
        for (bit, weight) in self.simhash_weights.iter_mut().enumerate() {
            if ((h >> bit) & 1) == 1 {
                *weight = weight.saturating_add(1);
            } else {
                *weight = weight.saturating_sub(1);
            }
        }
        self.token_buf.clear();
    }

    pub fn finalize(mut self) -> BodyMetricsSnapshot {
        if self.in_word {
            self.flush_token();
        }
        let line_count = if self.decoded_bytes == 0 {
            0
        } else {
            self.line_count + 1
        };
        let mut simhash = 0u64;
        for (bit, &weight) in self.simhash_weights.iter().enumerate() {
            if weight > 0 {
                simhash |= 1u64 << bit;
            }
        }
        BodyMetricsSnapshot {
            decoded_bytes: self.decoded_bytes,
            line_count,
            word_count: self.word_count,
            char_count: self.char_count,
            sha256: self.sha256.finalize().into(),
            simhash,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct BodyMetricsSnapshot {
    pub decoded_bytes: u64,
    pub line_count: u64,
    pub word_count: u64,
    pub char_count: u64,
    pub sha256: [u8; 32],
    pub simhash: u64,
}

/// Deterministic FNV-1a 64-bit hash.
pub fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Hash ordered response header names (ASCII lowercased) to detect added/missing headers.
pub fn hash_header_names(headers: &[RawHeader]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for h in headers {
        for &b in &h.name {
            hash ^= b.to_ascii_lowercase() as u64;
            hash = hash.wrapping_mul(0x100000001b3);
        }
        hash ^= b'\n' as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Compute a structural skeleton hash for JSON (key paths) or HTML (tag sequence).
pub fn compute_structure_hash(content_type: Option<&str>, body: &[u8]) -> Option<u64> {
    if body.is_empty() {
        return None;
    }
    let ct = content_type.unwrap_or("").to_ascii_lowercase();
    if ct.contains("json") || body.first() == Some(&b'{') || body.first() == Some(&b'[') {
        if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body) {
            let mut paths = BTreeSet::new();
            collect_json_skeleton(&val, "", &mut paths, 0);
            let mut acc = Vec::new();
            for p in paths {
                acc.extend_from_slice(p.as_bytes());
                acc.push(b'\n');
            }
            return Some(fnv1a_64(&acc));
        }
    }
    if ct.contains("html") || ct.contains("xml") {
        let mut tags = Vec::new();
        let mut i = 0;
        while i < body.len() {
            if body[i] == b'<' {
                let start = i + 1;
                let mut end = start;
                while end < body.len()
                    && !body[end].is_ascii_whitespace()
                    && body[end] != b'>'
                    && body[end] != b'/'
                {
                    end += 1;
                }
                if end > start {
                    for &b in &body[start..end] {
                        tags.push(b.to_ascii_lowercase());
                    }
                    tags.push(b';');
                }
                i = end;
            } else {
                i += 1;
            }
        }
        if !tags.is_empty() {
            return Some(fnv1a_64(&tags));
        }
    }
    None
}

fn collect_json_skeleton(
    val: &serde_json::Value,
    prefix: &str,
    out: &mut BTreeSet<String>,
    depth: usize,
) {
    if depth > 16 || out.len() > 512 {
        return;
    }
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                let p = format!("{prefix}/{k}");
                out.insert(format!("{p}:{}", json_kind(v)));
                collect_json_skeleton(v, &p, out, depth + 1);
            }
        }
        serde_json::Value::Array(arr) => {
            if let Some(first) = arr.first() {
                let p = format!("{prefix}[]");
                out.insert(format!("{p}:{}", json_kind(first)));
                collect_json_skeleton(first, &p, out, depth + 1);
            }
        }
        _ => {}
    }
}

fn json_kind(v: &serde_json::Value) -> &'static str {
    match v {
        serde_json::Value::Null => "null",
        serde_json::Value::Bool(_) => "bool",
        serde_json::Value::Number(_) => "num",
        serde_json::Value::String(_) => "str",
        serde_json::Value::Array(_) => "arr",
        serde_json::Value::Object(_) => "obj",
    }
}

/// Normalize a Content-Type header value to its lowercase media type without parameters.
pub fn normalize_content_type(raw: &str) -> String {
    raw.split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}
