//! QUIC + sans-IO HTTP/3 & QPACK client engine (RFC 9000 / RFC 9114 / RFC 9204).

pub mod conn;
pub mod frame;
pub mod qpack;
pub mod varint;

use async_trait::async_trait;
use bytes::Bytes;
use engine_core::{ConnectOptions, EngineError, RequestOptions, Target, WireRequest, WireResponse};

pub use conn::{H3ConnTimings, H3ConnectedMeta, H3ExchangeOutput, QuinnH3Connection, StagedH3Stream};
pub use frame::{
    decode_h3_settings, encode_h3_frame, encode_h3_settings, frame_type, read_h3_frame_async,
    stream_type, try_decode_h3_frame, H3Frame,
};
pub use qpack::{decode_qpack_fields, encode_qpack_fields, QPACK_STATIC_TABLE};
pub use varint::{decode_varint, encode_varint, read_varint_async, varint_len, MAX_VARINT};

/// Transport abstraction allowing `quinn` (pure Rust, default) or future `quiche` backends.
#[async_trait]
pub trait QuicTransport: Send + Sync {
    async fn connect(
        &self,
        target: &Target,
        opts: &ConnectOptions,
    ) -> Result<(QuinnH3Connection, H3ConnectedMeta), EngineError>;
}

/// Default `quinn`-backed QUIC transport.
#[derive(Clone, Debug, Default)]
pub struct QuinnTransport;

#[async_trait]
impl QuicTransport for QuinnTransport {
    async fn connect(
        &self,
        target: &Target,
        opts: &ConnectOptions,
    ) -> Result<(QuinnH3Connection, H3ConnectedMeta), EngineError> {
        QuinnH3Connection::connect(target, opts).await
    }
}

/// High-level HTTP/3 connection trait (implemented by `QuinnH3Connection`).
#[async_trait]
pub trait H3Connection: Send + Sync {
    async fn send(
        &mut self,
        target: &Target,
        request: WireRequest,
        opts: &RequestOptions,
    ) -> Result<WireResponse, EngineError>;

    async fn send_coalesced_burst(
        &mut self,
        target: &Target,
        requests: Vec<WireRequest>,
        opts: &RequestOptions,
    ) -> Result<Vec<WireResponse>, EngineError>;

    async fn write_datagram(&mut self, payload: Bytes) -> Result<(), EngineError>;
}

#[async_trait]
impl H3Connection for QuinnH3Connection {
    async fn send(
        &mut self,
        target: &Target,
        request: WireRequest,
        opts: &RequestOptions,
    ) -> Result<WireResponse, EngineError> {
        let out = self
            .send_request(&request, target, opts, false, H3ConnTimings::default())
            .await?;
        Ok(out.response)
    }

    async fn send_coalesced_burst(
        &mut self,
        target: &Target,
        requests: Vec<WireRequest>,
        opts: &RequestOptions,
    ) -> Result<Vec<WireResponse>, EngineError> {
        let items: Vec<(WireRequest, Target, RequestOptions)> = requests
            .into_iter()
            .map(|r| (r, target.clone(), opts.clone()))
            .collect();
        let staged = self.stage_burst(&items).await?;
        let results = self.release_burst(staged, H3ConnTimings::default()).await;
        let mut responses = Vec::with_capacity(results.len());
        for res in results {
            responses.push(res?.response);
        }
        Ok(responses)
    }

    async fn write_datagram(&mut self, payload: Bytes) -> Result<(), EngineError> {
        self.send_datagram(payload)
    }
}

pub fn unsupported_error() -> EngineError {
    EngineError::UnsupportedProtocol("http/3 requires an https target".into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::BytesMut;
    use engine_core::{HpackEncodingPolicy, HpackField};

    #[test]
    fn varint_round_trip_across_all_4_lengths() {
        let cases = [
            (0u64, 1),
            (37, 1),
            (63, 1),
            (64, 2),
            (15_293, 2),
            (16_383, 2),
            (16_384, 4),
            (494_878_333, 4),
            (1_073_741_823, 4),
            (1_073_741_824, 8),
            (151_288_809_941_952_652, 8),
            (MAX_VARINT, 8),
        ];
        for (val, expected_len) in cases {
            assert_eq!(varint_len(val).unwrap(), expected_len);
            let mut buf = BytesMut::new();
            encode_varint(val, &mut buf).unwrap();
            assert_eq!(buf.len(), expected_len);
            let (decoded, consumed) = decode_varint(&buf).unwrap().unwrap();
            assert_eq!(decoded, val);
            assert_eq!(consumed, expected_len);
        }
    }

    #[test]
    fn h3_frame_and_settings_round_trip_including_grease() {
        let settings_wire = encode_h3_settings(&[(0x01, 0), (0x06, 262144), (0x33, 1)], true).unwrap();
        let mut buf = BytesMut::from(&settings_wire[..]);
        let frame = try_decode_h3_frame(&mut buf).unwrap().unwrap();
        assert_eq!(frame.frame_type, frame_type::SETTINGS);
        let decoded = decode_h3_settings(&frame.payload).unwrap();
        assert_eq!(decoded.len(), 4);
        assert_eq!(decoded[0], (0x01, 0));
        assert_eq!(decoded[1], (0x06, 262144));
        assert_eq!(decoded[2], (0x33, 1));
        // 4th is GREASE (0x1f * 7 + 0x21 = 0xfa)
        assert_eq!(decoded[3].0, 0x1f * 7 + 0x21);

        // Unknown / custom raw frame type
        let mut custom = BytesMut::new();
        encode_h3_frame(0x21, b"raw-h3-payload", &mut custom).unwrap();
        let f2 = try_decode_h3_frame(&mut custom).unwrap().unwrap();
        assert_eq!(f2.frame_type, 0x21);
        assert_eq!(f2.payload, Bytes::from_static(b"raw-h3-payload"));
    }

    #[test]
    fn qpack_static_huffman_and_non_rfc_raw_headers_round_trip() {
        let fields = vec![
            HpackField {
                name: Bytes::from_static(b":method"),
                value: Bytes::from_static(b"GET"),
                never_index: false,
            },
            HpackField {
                name: Bytes::from_static(b":scheme"),
                value: Bytes::from_static(b"https"),
                never_index: false,
            },
            HpackField {
                name: Bytes::from_static(b":authority"),
                value: Bytes::from_static(b"h3.example.test"),
                never_index: false,
            },
            HpackField {
                name: Bytes::from_static(b":path"),
                value: Bytes::from_static(b"/v1/items?a=1"),
                never_index: false,
            },
            HpackField {
                name: Bytes::from_static(b"X-Weird_Case"),
                value: Bytes::from_static(b"val with spaces\x01"),
                never_index: true,
            },
        ];

        for policy in [
            HpackEncodingPolicy::Standard,
            HpackEncodingPolicy::LiteralWithoutIndexing,
            HpackEncodingPolicy::LiteralNeverIndexed,
            HpackEncodingPolicy::NoHuffman,
        ] {
            let mut enc = BytesMut::new();
            encode_qpack_fields(&fields, policy, &mut enc);
            let dec = decode_qpack_fields(&enc).unwrap();
            assert_eq!(dec.len(), fields.len());
            for (orig, (k, v)) in fields.iter().zip(dec.iter()) {
                assert_eq!(&orig.name, k);
                assert_eq!(&orig.value, v);
            }
        }
    }
}
