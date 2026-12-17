//! Unified sans-IO HTTP/2 engine: RFC 7541 HPACK (with Huffman + non-RFC raw bytes),
//! 9-byte binary frame codec, browser `Http2Profile` fingerprinting, and single-packet sync.

pub mod conn;
pub mod frame;
pub mod hpack;
pub mod huffman;

pub use conn::{
    build_h2_header_fields, H2ConnTimings, H2Connection, H2ExchangeOutput, H2MultiplexClient,
    StagedH2Stream,
};
pub use frame::{
    decode_settings_entries, encode_goaway, encode_ping, encode_raw_frame, encode_rst_stream,
    encode_settings, encode_settings_ack, encode_window_update, encode_wire_frame,
    extract_data_payload, extract_headers_fragment, flags, frame_type, settings_id,
    try_decode_wire_frame, FrameHeader, WireFrame, CLIENT_PREFACE,
};
pub use hpack::{HpackDecoder, HpackEncoder};

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::{Bytes, BytesMut};
    use engine_core::{HpackEncodingPolicy, HpackField, RawFrame, RawFramePayload};

    #[test]
    fn huffman_round_trip_ascii_and_binary() {
        let samples: &[&[u8]] = &[
            b"www.example.com",
            b"no-cache",
            b"custom-key",
            b"custom-value",
            b"Mon, 21 Oct 2013 20:13:21 GMT",
            b"https://www.example.com/api/v1?foo=bar&baz=123",
            &[0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff],
        ];
        for sample in samples {
            let encoded = huffman::encode(sample);
            let decoded = huffman::decode(&encoded).unwrap();
            assert_eq!(&decoded, sample);
        }
    }

    #[test]
    fn hpack_rfc7541_dynamic_table_and_non_rfc_raw_headers() {
        let mut enc = HpackEncoder::default();
        let mut dec = HpackDecoder::default();

        // Request 1: Standard indexed + incremental dynamic table population.
        let req1 = vec![
            HpackField { name: Bytes::from_static(b":method"), value: Bytes::from_static(b"GET"), never_index: false },
            HpackField { name: Bytes::from_static(b":scheme"), value: Bytes::from_static(b"https"), never_index: false },
            HpackField { name: Bytes::from_static(b":path"), value: Bytes::from_static(b"/v1/items"), never_index: false },
            HpackField { name: Bytes::from_static(b":authority"), value: Bytes::from_static(b"api.example.test"), never_index: false },
            HpackField { name: Bytes::from_static(b"x-custom"), value: Bytes::from_static(b"alpha"), never_index: false },
        ];
        let mut block1 = BytesMut::new();
        enc.encode(&req1, HpackEncodingPolicy::Standard, &mut block1);
        let dec1 = dec.decode(&block1).unwrap();
        assert_eq!(dec1.len(), 5);
        assert_eq!(&dec1[4].name[..], b"x-custom");
        assert_eq!(&dec1[4].value[..], b"alpha");

        // Request 2: Reuses dynamic table entries (much smaller wire block).
        let mut block2 = BytesMut::new();
        enc.encode(&req1, HpackEncodingPolicy::Standard, &mut block2);
        assert!(block2.len() < block1.len());
        let dec2 = dec.decode(&block2).unwrap();
        assert_eq!(dec1, dec2);

        // Request 3: Non-RFC uppercase header name & weird pseudo-header with LiteralWithoutIndexing.
        let raw_fields = vec![
            HpackField { name: Bytes::from_static(b"X-UPPER-CASE"), value: Bytes::from_static(b"Val With Spaces"), never_index: false },
            HpackField { name: Bytes::from_static(b":custom-pseudo"), value: Bytes::from_static(b"123"), never_index: false },
        ];
        let mut block3 = BytesMut::new();
        enc.encode(&raw_fields, HpackEncodingPolicy::LiteralWithoutIndexing, &mut block3);
        let dec3 = dec.decode(&block3).unwrap();
        assert_eq!(&dec3[0].name[..], b"X-UPPER-CASE");
        assert_eq!(&dec3[1].name[..], b":custom-pseudo");
    }

    #[test]
    fn frame_codec_round_trip_and_custom_unknown_raw_frame() {
        let mut buf = BytesMut::new();
        let mut enc = HpackEncoder::default();

        encode_settings(&[(settings_id::ENABLE_PUSH, 0), (settings_id::MAX_FRAME_SIZE, 32768)], &mut buf);
        encode_raw_frame(
            &RawFrame {
                frame_type: 0xfe, // Custom/experimental frame type
                flags: 0x05,
                stream_id: Some(7),
                payload: RawFramePayload::Opaque {
                    bytes: Bytes::from_static(b"raw-frame-payload"),
                },
            },
            1,
            &mut enc,
            &mut buf,
        );

        let f1 = try_decode_wire_frame(&mut buf).unwrap();
        assert_eq!(f1.header.frame_type, frame_type::SETTINGS);
        assert_eq!(decode_settings_entries(&f1.payload), vec![(0x2, 0), (0x5, 32768)]);

        let f2 = try_decode_wire_frame(&mut buf).unwrap();
        assert_eq!(f2.header.frame_type, 0xfe);
        assert_eq!(f2.header.flags, 0x05);
        assert_eq!(f2.header.stream_id, 7);
        assert_eq!(&f2.payload[..], b"raw-frame-payload");
        assert!(try_decode_wire_frame(&mut buf).is_none());
    }
}
