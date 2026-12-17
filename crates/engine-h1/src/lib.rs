//! Sans-IO HTTP/1.x raw serializer, tolerant response parser, decompression-bomb protection,
//! and buffered connection supporting pipelining, upgrade handoff, and last-byte sync.

pub mod codec;
pub mod conn;
pub mod decompress;

pub use codec::{serialize_request, split_tail, try_parse_head, BodyFraming, ChunkStep, ChunkedDecoder, ParsedHead};
pub use conn::{ConnTimings, H1Connection, H1ExchangeOutput};
pub use decompress::{BodyCollector, CollectedBody};

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::{Bytes, BytesMut};
    use engine_core::ParseAnomaly;
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;

    #[test]
    fn parse_head_detects_duplicate_cl_and_cl_te_conflict() {
        let raw = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 10\r\nTransfer-Encoding: chunked\r\n\r\n";
        let parsed = try_parse_head(raw, false).unwrap().unwrap();
        assert_eq!(parsed.status_code, Some(200));
        assert_eq!(parsed.framing, BodyFraming::Chunked);
        assert!(parsed
            .anomalies
            .iter()
            .any(|a| matches!(a, ParseAnomaly::DuplicateContentLength { .. })));
        assert!(parsed
            .anomalies
            .iter()
            .any(|a| matches!(a, ParseAnomaly::ConflictingTransferEncodingAndContentLength)));
    }

    #[test]
    fn parse_head_tolerates_malformed_status_and_lf_only() {
        let raw = b"WEIRD/9.9 201 Created\nX-Custom: val\n\nbody";
        let parsed = try_parse_head(raw, false).unwrap().unwrap();
        assert_eq!(parsed.status_code, Some(201));
        assert_eq!(parsed.headers.len(), 1);
        assert!(parsed
            .anomalies
            .iter()
            .any(|a| matches!(a, ParseAnomaly::NonStandardLineEnding { .. })));
        assert!(parsed
            .anomalies
            .iter()
            .any(|a| matches!(a, ParseAnomaly::MalformedStatusLine { .. })));
    }

    #[test]
    fn chunked_decoder_handles_extensions_and_trailers() {
        let mut buf = BytesMut::from(
            &b"4;ext=1\r\nWiki\r\n5\r\npedia\r\n0\r\nX-Checksum: abc123\r\n\r\n"[..],
        );
        let mut dec = ChunkedDecoder::new();
        let mut out = Vec::new();
        let trailers;
        loop {
            match dec.decode(&mut buf).unwrap() {
                ChunkStep::Data(d) => out.extend_from_slice(&d),
                ChunkStep::Done { trailers: t, .. } => {
                    trailers = t;
                    break;
                }
                ChunkStep::NeedMore => panic!("unexpected NeedMore"),
            }
        }
        assert_eq!(out, b"Wikipedia");
        assert_eq!(trailers.len(), 1);
        assert_eq!(&trailers[0].name[..], b"X-Checksum");
        assert_eq!(&trailers[0].value[..], b"abc123");
    }

    #[test]
    fn gzip_decompression_enforces_bomb_limit() {
        // Compress 64 KiB of zeroes into a tiny gzip payload (~100 bytes),
        // then decode with a strict 1024-byte decoded cap.
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&vec![b'A'; 65536]).unwrap();
        let gz = enc.finish().unwrap();
        assert!(gz.len() < 512);

        let mut collector = BodyCollector::new(Some("gzip".into()), 256, 1024);
        collector.push_wire_chunk(&gz);
        let collected = collector.finalize();

        assert_eq!(collected.metrics.decoded_bytes, 1024);
        assert_eq!(collected.stored_body.len(), 256);
        assert!(collected.truncated);
        assert!(collected
            .anomalies
            .iter()
            .any(|a| matches!(a, ParseAnomaly::DecompressionLimitExceeded { limit_bytes: 1024 })));
    }

    #[test]
    fn split_tail_splits_final_byte_cleanly() {
        let wire = Bytes::from_static(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        let (prefix, tail) = split_tail(&wire, 1);
        assert_eq!(&tail[..], b"\n");
        assert_eq!(prefix.len() + tail.len(), wire.len());
    }
}
