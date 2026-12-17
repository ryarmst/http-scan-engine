use std::io::Read;

use bytes::{Bytes, BytesMut};
use engine_core::{BodyMetricsSnapshot, ParseAnomaly, StreamingBodyMetrics};
use flate2::read::{DeflateDecoder, GzDecoder};

/// Accumulates wire body bytes, optionally decompresses with a strict bomb cap,
/// feeds `StreamingBodyMetrics`, and caps the retained `WireResponse.body`.
pub struct BodyCollector {
    wire_bytes: u64,
    content_encoding: Option<String>,
    raw_encoded: Vec<u8>,
    max_store_bytes: usize,
    max_decoded_bytes: usize,
    /// When no Content-Encoding is present, we stream directly into metrics + bounded store
    /// without buffering the full wire body in RAM.
    direct_metrics: Option<StreamingBodyMetrics>,
    direct_store: BytesMut,
    direct_truncated: bool,
    anomalies: Vec<ParseAnomaly>,
}

pub struct CollectedBody {
    pub stored_body: Bytes,
    pub wire_bytes: u64,
    pub metrics: BodyMetricsSnapshot,
    pub truncated: bool,
    pub anomalies: Vec<ParseAnomaly>,
}

impl BodyCollector {
    pub fn new(
        content_encoding: Option<String>,
        max_store_bytes: usize,
        max_decoded_bytes: usize,
    ) -> Self {
        let normalized = content_encoding
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty() && s != "identity");
        let is_encoded = normalized.is_some();
        Self {
            wire_bytes: 0,
            content_encoding: normalized,
            raw_encoded: Vec::new(),
            max_store_bytes,
            max_decoded_bytes,
            direct_metrics: if is_encoded {
                None
            } else {
                Some(StreamingBodyMetrics::new())
            },
            direct_store: BytesMut::new(),
            direct_truncated: false,
            anomalies: Vec::new(),
        }
    }

    pub fn push_wire_chunk(&mut self, chunk: &[u8]) {
        if chunk.is_empty() {
            return;
        }
        self.wire_bytes += chunk.len() as u64;
        if let Some(metrics) = &mut self.direct_metrics {
            metrics.update(chunk);
            if self.direct_store.len() < self.max_store_bytes {
                let remaining = self.max_store_bytes - self.direct_store.len();
                let take = remaining.min(chunk.len());
                self.direct_store.extend_from_slice(&chunk[..take]);
                if take < chunk.len() {
                    self.direct_truncated = true;
                }
            } else {
                self.direct_truncated = true;
            }
        } else {
            // Cap raw compressed buffer to max_decoded_bytes as well to bound memory.
            if self.raw_encoded.len() < self.max_decoded_bytes {
                let remaining = self.max_decoded_bytes - self.raw_encoded.len();
                let take = remaining.min(chunk.len());
                self.raw_encoded.extend_from_slice(&chunk[..take]);
            }
        }
    }

    pub fn finalize(mut self) -> CollectedBody {
        if let Some(metrics) = self.direct_metrics.take() {
            return CollectedBody {
                stored_body: self.direct_store.freeze(),
                wire_bytes: self.wire_bytes,
                metrics: metrics.finalize(),
                truncated: self.direct_truncated,
                anomalies: self.anomalies,
            };
        }

        let enc = self.content_encoding.as_deref().unwrap_or("");
        let mut metrics = StreamingBodyMetrics::new();
        let mut stored = BytesMut::new();
        let mut truncated = false;

        let decode_result = match enc {
            "gzip" | "x-gzip" => stream_bounded_read(
                GzDecoder::new(self.raw_encoded.as_slice()),
                self.max_decoded_bytes,
                self.max_store_bytes,
                &mut metrics,
                &mut stored,
                &mut truncated,
                &mut self.anomalies,
            ),
            "deflate" => stream_bounded_read(
                DeflateDecoder::new(self.raw_encoded.as_slice()),
                self.max_decoded_bytes,
                self.max_store_bytes,
                &mut metrics,
                &mut stored,
                &mut truncated,
                &mut self.anomalies,
            ),
            "br" => stream_bounded_read(
                brotli::Decompressor::new(self.raw_encoded.as_slice(), 4096),
                self.max_decoded_bytes,
                self.max_store_bytes,
                &mut metrics,
                &mut stored,
                &mut truncated,
                &mut self.anomalies,
            ),
            _ => {
                // Unknown Content-Encoding: treat bytes as-is without failing.
                metrics.update(&self.raw_encoded);
                let take = self.max_store_bytes.min(self.raw_encoded.len());
                stored.extend_from_slice(&self.raw_encoded[..take]);
                if take < self.raw_encoded.len() {
                    truncated = true;
                }
                Ok(())
            }
        };

        if let Err(err_msg) = decode_result {
            self.anomalies.push(ParseAnomaly::DecompressionFailed {
                encoding: enc.to_string(),
                detail: err_msg,
            });
            // Fall back to raw wire bytes so caller still sees what the server sent.
            metrics = StreamingBodyMetrics::new();
            metrics.update(&self.raw_encoded);
            stored.clear();
            let take = self.max_store_bytes.min(self.raw_encoded.len());
            stored.extend_from_slice(&self.raw_encoded[..take]);
            truncated = take < self.raw_encoded.len();
        }

        CollectedBody {
            stored_body: stored.freeze(),
            wire_bytes: self.wire_bytes,
            metrics: metrics.finalize(),
            truncated,
            anomalies: self.anomalies,
        }
    }
}

fn stream_bounded_read<R: Read>(
    mut reader: R,
    max_decoded: usize,
    max_store: usize,
    metrics: &mut StreamingBodyMetrics,
    stored: &mut BytesMut,
    truncated: &mut bool,
    anomalies: &mut Vec<ParseAnomaly>,
) -> Result<(), String> {
    let mut total_decoded = 0usize;
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        let allowed = max_decoded.saturating_sub(total_decoded);
        let take_decoded = n.min(allowed);
        if take_decoded > 0 {
            let slice = &buf[..take_decoded];
            metrics.update(slice);
            total_decoded += take_decoded;
            if stored.len() < max_store {
                let rem = max_store - stored.len();
                let take_store = rem.min(slice.len());
                stored.extend_from_slice(&slice[..take_store]);
                if take_store < slice.len() {
                    *truncated = true;
                }
            } else {
                *truncated = true;
            }
        }
        if take_decoded < n {
            *truncated = true;
            anomalies.push(ParseAnomaly::DecompressionLimitExceeded {
                limit_bytes: max_decoded,
            });
            break;
        }
    }
    Ok(())
}
