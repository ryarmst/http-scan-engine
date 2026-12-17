//! Sans-IO RFC 6455 WebSocket scanning engine consuming `engine-h1`'s `UpgradedStream`.
//!
//! Supports standard text/binary/control messages alongside low-level raw framing
//! (arbitrary opcodes, RSV1–3 bits, custom/omitted masking, fragmentation) and
//! synchronized multi-frame bursts.

pub mod frame;
pub mod handshake;
pub mod session;

use engine_core::EngineError;
use engine_transport::UpgradedStream;

pub use frame::{encode_ws_frame, opcode, try_decode_ws_frame, WsFrame};
pub use handshake::{
    build_upgrade_request, compute_accept_key, generate_sec_ws_key, sha1,
    validate_upgrade_response, WsConnectOptions, WsHandshakeInfo, WS_GUID,
};
pub use session::{RawWsSession, WsDirection, WsFrameRecord, WsMessage, WsSession};

/// Construct a live `WsSession` from an `engine-h1` HTTP `101 Switching Protocols` handoff.
pub fn from_upgraded(
    upgraded: UpgradedStream,
    expected_key: &str,
    opts: WsConnectOptions,
) -> Result<Box<dyn WsSession>, EngineError> {
    let handshake = validate_upgrade_response(
        upgraded.response.clone(),
        expected_key,
        opts.validate_accept_key,
    )?;
    Ok(Box::new(RawWsSession::from_upgraded(
        upgraded, handshake, opts,
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::{Bytes, BytesMut};

    #[test]
    fn rfc6455_accept_key_official_vector() {
        // RFC 6455 Section 1.3 official test vector.
        let accept = compute_accept_key("dGhlIHNhbXBsZSBub25jZQ==");
        assert_eq!(accept, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    }

    #[test]
    fn ws_frame_codec_round_trip_small_medium_large_and_non_rfc() {
        let cases = vec![
            WsFrame::text("hello world").with_masking_key([0x37, 0xFA, 0x21, 0x3D]),
            WsFrame::binary(Bytes::from(vec![0xAB; 300])).with_masking_key([1, 2, 3, 4]),
            WsFrame::binary(Bytes::from(vec![0xCD; 70_000])).with_masking_key([9, 8, 7, 6]),
            // Non-RFC unmasked client frame with custom RSV1+RSV3 bits and reserved opcode 0x5
            WsFrame::raw(false, 0b101, 0x5, false, Bytes::from_static(b"weird-frame")),
            WsFrame::close(1000, "goodbye").with_masking_key([0xAA, 0xBB, 0xCC, 0xDD]),
        ];

        for orig in cases {
            let mut buf = BytesMut::new();
            let written = encode_ws_frame(&orig, &mut buf);
            assert_eq!(written, buf.len());
            let (decoded, consumed) = try_decode_ws_frame(&mut buf, 1024 * 1024)
                .unwrap()
                .unwrap();
            assert_eq!(consumed, written);
            assert!(buf.is_empty());
            assert_eq!(decoded, orig);
            if orig.opcode == opcode::CLOSE {
                assert_eq!(decoded.parse_close_payload(), Some((1000, "goodbye".into())));
            }
        }
    }
}
