//! RFC 9114 HTTP/3 frame and unidirectional stream codecs (sans-IO + async stream helpers).

use bytes::{Buf, Bytes, BytesMut};
use engine_core::EngineError;

use crate::varint::{decode_varint, encode_varint, read_varint_async};

/// RFC 9114 Section 7.2 HTTP/3 frame type identifiers.
pub mod frame_type {
    pub const DATA: u64 = 0x00;
    pub const HEADERS: u64 = 0x01;
    pub const CANCEL_PUSH: u64 = 0x03;
    pub const SETTINGS: u64 = 0x04;
    pub const PUSH_PROMISE: u64 = 0x05;
    pub const GOAWAY: u64 = 0x07;
    pub const MAX_PUSH_ID: u64 = 0x0D;
}

/// RFC 9114 Section 6.2 & RFC 9204 Section 4.2 unidirectional stream types.
pub mod stream_type {
    pub const CONTROL: u64 = 0x00;
    pub const PUSH: u64 = 0x01;
    pub const QPACK_ENCODER: u64 = 0x02;
    pub const QPACK_DECODER: u64 = 0x03;
}

/// Raw RFC 9114 HTTP/3 frame preserving arbitrary/unknown/GREASE frame types.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct H3Frame {
    pub frame_type: u64,
    pub payload: Bytes,
}

/// Encode an HTTP/3 frame (`Type (varint) || Length (varint) || Payload`) into `out`.
pub fn encode_h3_frame(frame_type: u64, payload: &[u8], out: &mut BytesMut) -> Result<(), EngineError> {
    encode_varint(frame_type, out)?;
    encode_varint(payload.len() as u64, out)?;
    out.extend_from_slice(payload);
    Ok(())
}

/// Try decoding a complete HTTP/3 frame from `buf`, advancing `buf` on success.
pub fn try_decode_h3_frame(buf: &mut BytesMut) -> Result<Option<H3Frame>, EngineError> {
    let Some((ftype, t_len)) = decode_varint(buf)? else {
        return Ok(None);
    };
    let Some((flen, l_len)) = decode_varint(&buf[t_len..])? else {
        return Ok(None);
    };
    let header_len = t_len + l_len;
    let payload_len = usize::try_from(flen)
        .map_err(|_| EngineError::Parse(format!("H3 frame length too large: {flen}")))?;
    if buf.len() < header_len + payload_len {
        return Ok(None);
    }
    buf.advance(header_len);
    let payload = buf.split_to(payload_len).freeze();
    Ok(Some(H3Frame {
        frame_type: ftype,
        payload,
    }))
}

/// Read a single HTTP/3 frame directly from a `quinn::RecvStream`.
/// Returns `Ok(None)` on clean FIN before any frame header byte.
pub async fn read_h3_frame_async(
    recv: &mut quinn::RecvStream,
    max_frame_bytes: usize,
) -> Result<Option<H3Frame>, EngineError> {
    let Some(ftype) = read_varint_async(recv).await? else {
        return Ok(None);
    };
    let flen = read_varint_async(recv)
        .await?
        .ok_or_else(|| EngineError::Parse("unexpected FIN inside H3 frame header".into()))?;
    let payload_len = usize::try_from(flen)
        .map_err(|_| EngineError::Parse(format!("H3 frame length overflow: {flen}")))?;
    if payload_len > max_frame_bytes {
        return Err(EngineError::Parse(format!(
            "H3 frame payload {payload_len} exceeds cap {max_frame_bytes}"
        )));
    }
    let mut payload = vec![0u8; payload_len];
    if payload_len > 0 {
        recv.read_exact(&mut payload)
            .await
            .map_err(|e| EngineError::Transport(format!("truncated H3 frame payload: {e}")))?;
    }
    Ok(Some(H3Frame {
        frame_type: ftype,
        payload: Bytes::from(payload),
    }))
}

/// Encode an HTTP/3 `SETTINGS` frame payload (`*(Identifier (varint), Value (varint))`).
pub fn encode_h3_settings(entries: &[(u64, u64)], send_grease: bool) -> Result<Bytes, EngineError> {
    let mut payload = BytesMut::new();
    for &(id, val) in entries {
        encode_varint(id, &mut payload)?;
        encode_varint(val, &mut payload)?;
    }
    if send_grease {
        // RFC 9114 Section 7.2.4.1 reserved setting identifier of the form 0x1f * N + 0x21.
        let grease_id = 0x1f * 7 + 0x21;
        encode_varint(grease_id, &mut payload)?;
        encode_varint(0, &mut payload)?;
    }
    let mut frame = BytesMut::new();
    encode_h3_frame(frame_type::SETTINGS, &payload, &mut frame)?;
    Ok(frame.freeze())
}

/// Decode an HTTP/3 `SETTINGS` frame payload into `(id, value)` pairs.
pub fn decode_h3_settings(payload: &[u8]) -> Result<Vec<(u64, u64)>, EngineError> {
    let mut entries = Vec::new();
    let mut pos = 0;
    while pos < payload.len() {
        let (id, n1) = decode_varint(&payload[pos..])?
            .ok_or_else(|| EngineError::Parse("truncated H3 SETTINGS identifier".into()))?;
        pos += n1;
        let (val, n2) = decode_varint(&payload[pos..])?
            .ok_or_else(|| EngineError::Parse("truncated H3 SETTINGS value".into()))?;
        pos += n2;
        entries.push((id, val));
    }
    Ok(entries)
}
