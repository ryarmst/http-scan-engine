use std::io::Read;

use bytes::{Bytes, BytesMut};
use flate2::read::{DeflateDecoder, GzDecoder};

use crate::{compute_structure_hash, BodyMetricsSnapshot, ParseAnomaly, StreamingBodyMetrics};

/// Accumulates wire body bytes, optionally decompresses with a strict bomb cap,
/// feeds `StreamingBodyMetrics`, and caps the retained `WireResponse.body`. The body is kept
/// up to `max_decoded_bytes` until the end, so that the structure hash covers all of it.
pub struct BodyCollector {
    wire_bytes: u64,
    content_encoding: Option<String>,
    raw_encoded: Vec<u8>,
    max_store_bytes: usize,
    max_decoded_bytes: usize,
    direct_metrics: Option<StreamingBodyMetrics>,
    direct_store: BytesMut,
    direct_truncated: bool,
    anomalies: Vec<ParseAnomaly>,
}

pub struct CollectedBody {
    pub stored_body: Bytes,
    pub wire_bytes: u64,
    pub metrics: BodyMetricsSnapshot,
    pub structure_hash: Option<u64>,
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
            let limit = self.max_decoded_bytes.max(self.max_store_bytes);
            if self.direct_store.len() < limit {
                let remaining = limit - self.direct_store.len();
                let take = remaining.min(chunk.len());
                self.direct_store.extend_from_slice(&chunk[..take]);
                if take < chunk.len() {
                    self.direct_truncated = true;
                }
            } else {
                self.direct_truncated = true;
            }
        } else if self.raw_encoded.len() < self.max_decoded_bytes {
            let remaining = self.max_decoded_bytes - self.raw_encoded.len();
            let take = remaining.min(chunk.len());
            self.raw_encoded.extend_from_slice(&chunk[..take]);
        }
    }

    /// `content_type` in its normal form, for the structure hash.
    pub fn finalize(self, content_type: Option<&str>) -> CollectedBody {
        let max_store_bytes = self.max_store_bytes;
        let mut collected = self.collect();
        collected.structure_hash = compute_structure_hash(content_type, &collected.stored_body);
        if collected.stored_body.len() > max_store_bytes {
            // A copy, because a slice would keep the whole body in memory.
            let end = cut_point(&collected.stored_body, max_store_bytes);
            collected.stored_body = Bytes::copy_from_slice(&collected.stored_body[..end]);
            collected.truncated = true;
        }
        collected
    }

    fn collect(mut self) -> CollectedBody {
        if let Some(metrics) = self.direct_metrics.take() {
            return CollectedBody {
                stored_body: self.direct_store.freeze(),
                wire_bytes: self.wire_bytes,
                metrics: metrics.finalize(),
                structure_hash: None,
                truncated: self.direct_truncated,
                anomalies: self.anomalies,
            };
        }

        let enc = self.content_encoding.as_deref().unwrap_or("");
        let keep = self.max_decoded_bytes.max(self.max_store_bytes);
        let mut metrics = StreamingBodyMetrics::new();
        let mut stored = BytesMut::new();
        let mut truncated = false;

        let decode_result = match enc {
            "gzip" | "x-gzip" => stream_bounded_read(
                GzDecoder::new(self.raw_encoded.as_slice()),
                self.max_decoded_bytes,
                keep,
                &mut metrics,
                &mut stored,
                &mut truncated,
                &mut self.anomalies,
            ),
            "deflate" => stream_bounded_read(
                DeflateDecoder::new(self.raw_encoded.as_slice()),
                self.max_decoded_bytes,
                keep,
                &mut metrics,
                &mut stored,
                &mut truncated,
                &mut self.anomalies,
            ),
            "br" => stream_bounded_read(
                brotli::Decompressor::new(self.raw_encoded.as_slice(), 4096),
                self.max_decoded_bytes,
                keep,
                &mut metrics,
                &mut stored,
                &mut truncated,
                &mut self.anomalies,
            ),
            _ => {
                metrics.update(&self.raw_encoded);
                let take = keep.min(self.raw_encoded.len());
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
            metrics = StreamingBodyMetrics::new();
            metrics.update(&self.raw_encoded);
            stored.clear();
            let take = keep.min(self.raw_encoded.len());
            stored.extend_from_slice(&self.raw_encoded[..take]);
            truncated = take < self.raw_encoded.len();
        }

        CollectedBody {
            stored_body: stored.freeze(),
            wire_bytes: self.wire_bytes,
            metrics: metrics.finalize(),
            structure_hash: None,
            truncated,
            anomalies: self.anomalies,
        }
    }
}

/// Where to cut `body` to keep at most `max` bytes: up to three bytes earlier if a UTF-8 character
/// would be split. Other bytes are cut exactly at `max`.
pub fn cut_point(body: &[u8], max: usize) -> usize {
    if body.len() <= max {
        return body.len();
    }
    (max.saturating_sub(3)..max)
        .rev()
        .find(|&start| {
            let length = match body[start] {
                0xC2..=0xDF => 2,
                0xE0..=0xEF => 3,
                0xF0..=0xF4 => 4,
                _ => return false,
            };
            let end = start + length;
            end > max && body.get(start..end).is_some_and(|c| std::str::from_utf8(c).is_ok())
        })
        .unwrap_or(max)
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
