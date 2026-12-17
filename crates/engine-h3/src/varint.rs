//! RFC 9000 Section 16 QUIC variable-length integer codec.

use bytes::{BufMut, BytesMut};
use engine_core::EngineError;

/// Maximum representable RFC 9000 varint (`2^62 - 1`).
pub const MAX_VARINT: u64 = (1u64 << 62) - 1;

/// Encoded byte length of a QUIC varint (`1`, `2`, `4`, or `8`).
pub fn varint_len(val: u64) -> Result<usize, EngineError> {
    if val < (1 << 6) {
        Ok(1)
    } else if val < (1 << 14) {
        Ok(2)
    } else if val < (1 << 30) {
        Ok(4)
    } else if val <= MAX_VARINT {
        Ok(8)
    } else {
        Err(EngineError::Serialization(format!(
            "QUIC varint overflow: {val} > {MAX_VARINT}"
        )))
    }
}

/// Append a QUIC variable-length integer to `out`.
pub fn encode_varint(val: u64, out: &mut BytesMut) -> Result<(), EngineError> {
    if val < (1 << 6) {
        out.put_u8(val as u8);
    } else if val < (1 << 14) {
        let v = (val as u16) | 0x4000;
        out.put_u16(v);
    } else if val < (1 << 30) {
        let v = (val as u32) | 0x8000_0000;
        out.put_u32(v);
    } else if val <= MAX_VARINT {
        let v = val | 0xC000_0000_0000_0000;
        out.put_u64(v);
    } else {
        return Err(EngineError::Serialization(format!(
            "QUIC varint overflow: {val} > {MAX_VARINT}"
        )));
    }
    Ok(())
}

/// Decode a QUIC variable-length integer from `input`, returning `(value, bytes_consumed)`.
/// Returns `Ok(None)` if `input` is truncated and needs more bytes.
pub fn decode_varint(input: &[u8]) -> Result<Option<(u64, usize)>, EngineError> {
    let Some(&first) = input.first() else {
        return Ok(None);
    };
    let len = 1usize << (first >> 6);
    if input.len() < len {
        return Ok(None);
    }
    let val = match len {
        1 => (first & 0x3F) as u64,
        2 => u16::from_be_bytes([first & 0x3F, input[1]]) as u64,
        4 => u32::from_be_bytes([first & 0x3F, input[1], input[2], input[3]]) as u64,
        8 => u64::from_be_bytes([
            first & 0x3F,
            input[1],
            input[2],
            input[3],
            input[4],
            input[5],
            input[6],
            input[7],
        ]),
        _ => unreachable!(),
    };
    Ok(Some((val, len)))
}

/// Read a QUIC variable-length integer directly from a `quinn::RecvStream`.
/// Returns `Ok(None)` on clean EOF before the first byte.
pub async fn read_varint_async(recv: &mut quinn::RecvStream) -> Result<Option<u64>, EngineError> {
    let mut first = [0u8; 1];
    match recv.read(&mut first).await {
        Ok(None) | Ok(Some(0)) => return Ok(None),
        Ok(Some(_)) => {}
        Err(e) => return Err(EngineError::Transport(format!("QUIC varint read error: {e}"))),
    }
    let len = 1usize << (first[0] >> 6);
    let mut buf = [0u8; 8];
    buf[0] = first[0];
    if len > 1 {
        recv.read_exact(&mut buf[1..len])
            .await
            .map_err(|e| EngineError::Parse(format!("truncated QUIC varint: {e}")))?;
    }
    let (val, _) = decode_varint(&buf[..len])?
        .ok_or_else(|| EngineError::Parse("failed decoding QUIC varint".into()))?;
    Ok(Some(val))
}
