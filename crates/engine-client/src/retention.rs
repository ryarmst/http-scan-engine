//! What a job keeps of each exchange. Triggers, extractors, hashes and counts see the whole
//! body, up to the decompression limit. It is cut only in the record that goes to the sink.

use bytes::Bytes;
use engine_core::{cut_point, ExchangeRecord, RawWireRetention, RequestOptions, RetentionPolicy, WireRequest};

/// What to keep of one exchange: the job's policy, and what its request asks for itself.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Keep<'a> {
    policy: &'a RetentionPolicy,
    max_response_body_bytes: usize,
    raw_wire: bool,
}

impl<'a> Keep<'a> {
    pub(crate) fn new(policy: &'a RetentionPolicy, options: &RequestOptions) -> Self {
        Self {
            policy,
            max_response_body_bytes: options
                .max_response_body_bytes
                .unwrap_or(policy.max_response_body_bytes),
            raw_wire: options.capture_raw_wire || policy.store_raw_wire == RawWireRetention::Always,
        }
    }

    /// Makes the engine give the whole body, and the bytes on the wire if they may be needed.
    pub(crate) fn whole(policy: &RetentionPolicy, options: &mut RequestOptions) {
        let max_decoded = options
            .max_decoded_body_bytes
            .unwrap_or(policy.max_decoded_body_bytes);
        options.max_decoded_body_bytes = Some(max_decoded);
        options.max_response_body_bytes = Some(max_decoded);
        options.capture_raw_wire |= policy.store_raw_wire != RawWireRetention::Never;
    }

    /// Reduces a record to what is stored.
    pub(crate) fn apply(&self, rec: &mut ExchangeRecord) {
        if self.policy.omit_request_secrets {
            omit_secrets(rec);
        }
        let matched = !rec.trigger_hits.is_empty();
        if !(self.raw_wire || matched && self.policy.store_raw_wire == RawWireRetention::MatchedOnly) {
            rec.request.raw_wire = None;
            if let Some(resp) = &mut rec.response {
                resp.raw_wire = None;
            }
        }
        if matched && self.policy.preserve_pinned_full {
            return;
        }
        if let WireRequest::Structured { body, .. } = &mut rec.request.request {
            rec.metrics.request_body_truncated |= cut(body, self.policy.max_request_body_bytes);
        }
        if let Some(resp) = &mut rec.response {
            let binary = self.policy.omit_binary_bodies
                && rec.metrics.content_type.as_deref().is_some_and(is_binary);
            let max = if binary { 0 } else { self.max_response_body_bytes };
            rec.metrics.body_truncated |= cut(&mut resp.body, max);
        }
    }
}

/// Keeps where a request went, and nothing that it carried.
fn omit_secrets(rec: &mut ExchangeRecord) {
    let sent = &mut rec.request;
    sent.raw_wire = None;
    // A short password could be guessed from it.
    sent.wire_sha256 = [0; 32];
    for p in &mut rec.applied_payloads {
        p.payload = Bytes::new();
    }
    match &mut sent.request {
        WireRequest::Structured { target, headers, body, .. } => {
            let end = target.iter().position(|b| matches!(b, b'?' | b'#')).unwrap_or(target.len());
            *target = Bytes::copy_from_slice(&target[..end]);
            for h in headers {
                if !h.name_eq_ignore_ascii_case(b"host") && !h.name_eq_ignore_ascii_case(b"content-type") {
                    h.value = Bytes::new();
                }
            }
            rec.metrics.request_body_truncated |= cut(body, 0);
        }
        WireRequest::RawBytes { bytes } => rec.metrics.request_body_truncated |= cut(bytes, 0),
        WireRequest::RawFrames { frames } => frames.clear(),
    }
}

/// Copies what is left, because a slice would keep the whole body in memory.
fn cut(body: &mut Bytes, max: usize) -> bool {
    if body.len() <= max {
        return false;
    }
    *body = Bytes::copy_from_slice(&body[..cut_point(body, max)]);
    true
}

/// Media and archives. Types that may hold anything, such as `application/octet-stream`, aren't
/// here, and neither is SVG, which is text and can hold scripts.
fn is_binary(content_type: &str) -> bool {
    const ARCHIVES: [&str; 8] = [
        "application/zip",
        "application/gzip",
        "application/x-gzip",
        "application/x-tar",
        "application/x-bzip2",
        "application/x-7z-compressed",
        "application/vnd.rar",
        "application/x-rar-compressed",
    ];
    let media = ["image/", "audio/", "video/", "font/"];
    media.iter().any(|m| content_type.starts_with(m)) && content_type != "image/svg+xml"
        || ARCHIVES.contains(&content_type)
}
