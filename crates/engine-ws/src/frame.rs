//! Sans-IO RFC 6455 WebSocket frame codec supporting both standard messages and low-level
//! wire manipulation (raw opcodes, RSV1–3 bits, custom masking keys, unmasked frames, fragmentation).

use bytes::{Buf, BufMut, Bytes, BytesMut};
use engine_core::EngineError;
use rand::RngCore;
use serde::{Deserialize, Serialize};

/// RFC 6455 Section 5.2 frame opcodes.
pub mod opcode {
    pub const CONTINUATION: u8 = 0x0;
    pub const TEXT: u8 = 0x1;
    pub const BINARY: u8 = 0x2;
    pub const CLOSE: u8 = 0x8;
    pub const PING: u8 = 0x9;
    pub const PONG: u8 = 0xA;
}

/// Flexible serialization for `Bytes` in JSON (UTF-8 string or raw byte array).
pub(crate) mod serde_ws_bytes {
    use bytes::Bytes;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &Bytes, s: S) -> Result<S::Ok, S::Error> {
        match std::str::from_utf8(bytes) {
            Ok(text) => s.serialize_str(text),
            Err(_) => s.serialize_bytes(bytes),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Bytes, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Flex {
            Str(String),
            Bytes(Vec<u8>),
        }
        match Flex::deserialize(d)? {
            Flex::Str(s) => Ok(Bytes::from(s)),
            Flex::Bytes(v) => Ok(Bytes::from(v)),
        }
    }
}

/// Raw RFC 6455 WebSocket wire frame (supports arbitrary opcodes, RSV bits, masking, and fragmentation).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsFrame {
    #[serde(default = "default_true")]
    pub fin: bool,
    /// 3-bit RSV1/RSV2/RSV3 bitmask (`0..=7`, placed into bits 6..4 of byte 0).
    #[serde(default)]
    pub rsv: u8,
    /// 4-bit opcode (`0..=15`).
    pub opcode: u8,
    /// Whether client-to-server masking bit is set (`true` per RFC 6455 for clients; set `false` for non-RFC testing).
    #[serde(default = "default_true")]
    pub masked: bool,
    /// Optional deterministic 4-byte masking key (random CSPRNG key generated if `None` and `masked == true`).
    #[serde(default)]
    pub masking_key: Option<[u8; 4]>,
    #[serde(default, with = "serde_ws_bytes")]
    pub payload: Bytes,
}

fn default_true() -> bool {
    true
}

impl WsFrame {
    pub fn text(msg: impl Into<String>) -> Self {
        Self {
            fin: true,
            rsv: 0,
            opcode: opcode::TEXT,
            masked: true,
            masking_key: None,
            payload: Bytes::from(msg.into()),
        }
    }

    pub fn binary(data: impl Into<Bytes>) -> Self {
        Self {
            fin: true,
            rsv: 0,
            opcode: opcode::BINARY,
            masked: true,
            masking_key: None,
            payload: data.into(),
        }
    }

    pub fn continuation(fin: bool, data: impl Into<Bytes>) -> Self {
        Self {
            fin,
            rsv: 0,
            opcode: opcode::CONTINUATION,
            masked: true,
            masking_key: None,
            payload: data.into(),
        }
    }

    pub fn ping(data: impl Into<Bytes>) -> Self {
        Self {
            fin: true,
            rsv: 0,
            opcode: opcode::PING,
            masked: true,
            masking_key: None,
            payload: data.into(),
        }
    }

    pub fn pong(data: impl Into<Bytes>) -> Self {
        Self {
            fin: true,
            rsv: 0,
            opcode: opcode::PONG,
            masked: true,
            masking_key: None,
            payload: data.into(),
        }
    }

    pub fn close(code: u16, reason: &str) -> Self {
        let mut buf = BytesMut::with_capacity(2 + reason.len());
        buf.put_u16(code);
        buf.extend_from_slice(reason.as_bytes());
        Self {
            fin: true,
            rsv: 0,
            opcode: opcode::CLOSE,
            masked: true,
            masking_key: None,
            payload: buf.freeze(),
        }
    }

    /// Low-level constructor preserving exact FIN, RSV bits, opcode, masking, and payload.
    pub fn raw(fin: bool, rsv: u8, opcode: u8, masked: bool, payload: Bytes) -> Self {
        Self {
            fin,
            rsv: rsv & 0x07,
            opcode: opcode & 0x0F,
            masked,
            masking_key: None,
            payload,
        }
    }

    pub fn with_masking_key(mut self, key: [u8; 4]) -> Self {
        self.masked = true;
        self.masking_key = Some(key);
        self
    }

    pub fn payload_text_lossy(&self) -> std::borrow::Cow<'_, str> {
        String::from_utf8_lossy(&self.payload)
    }

    /// Parse close status code + UTF-8 reason if this is a `CLOSE` frame with >= 2 payload bytes.
    pub fn parse_close_payload(&self) -> Option<(u16, String)> {
        if self.opcode != opcode::CLOSE || self.payload.len() < 2 {
            return None;
        }
        let code = u16::from_be_bytes([self.payload[0], self.payload[1]]);
        let reason = String::from_utf8_lossy(&self.payload[2..]).into_owned();
        Some((code, reason))
    }
}

/// Encode a `WsFrame` onto `out` according to RFC 6455 Section 5.2, returning bytes written.
pub fn encode_ws_frame(frame: &WsFrame, out: &mut BytesMut) -> usize {
    let start_len = out.len();
    let b0 = (if frame.fin { 0x80 } else { 0x00 })
        | ((frame.rsv & 0x07) << 4)
        | (frame.opcode & 0x0F);
    out.put_u8(b0);

    let mask_bit = if frame.masked { 0x80u8 } else { 0x00u8 };
    let len = frame.payload.len();
    if len <= 125 {
        out.put_u8(mask_bit | (len as u8));
    } else if len <= 65535 {
        out.put_u8(mask_bit | 126);
        out.put_u16(len as u16);
    } else {
        out.put_u8(mask_bit | 127);
        out.put_u64(len as u64);
    }

    if frame.masked {
        let key = frame.masking_key.unwrap_or_else(|| {
            let mut k = [0u8; 4];
            rand::thread_rng().fill_bytes(&mut k);
            k
        });
        out.extend_from_slice(&key);
        for (i, &byte) in frame.payload.iter().enumerate() {
            out.put_u8(byte ^ key[i & 3]);
        }
    } else {
        out.extend_from_slice(&frame.payload);
    }

    out.len() - start_len
}

/// Try decoding a single RFC 6455 frame from `buf`, advancing `buf` on success.
/// Returns `Ok(None)` if `buf` does not yet contain a complete frame.
pub fn try_decode_ws_frame(
    buf: &mut BytesMut,
    max_frame_bytes: usize,
) -> Result<Option<(WsFrame, usize)>, EngineError> {
    if buf.len() < 2 {
        return Ok(None);
    }

    let b0 = buf[0];
    let b1 = buf[1];
    let fin = (b0 & 0x80) != 0;
    let rsv = (b0 >> 4) & 0x07;
    let opcode = b0 & 0x0F;
    let masked = (b1 & 0x80) != 0;
    let len_indicator = b1 & 0x7F;

    let mut pos = 2usize;
    let payload_len: usize = match len_indicator {
        0..=125 => len_indicator as usize,
        126 => {
            if buf.len() < pos + 2 {
                return Ok(None);
            }
            let n = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
            pos += 2;
            n
        }
        127 => {
            if buf.len() < pos + 8 {
                return Ok(None);
            }
            let raw = u64::from_be_bytes([
                buf[pos],
                buf[pos + 1],
                buf[pos + 2],
                buf[pos + 3],
                buf[pos + 4],
                buf[pos + 5],
                buf[pos + 6],
                buf[pos + 7],
            ]);
            pos += 8;
            usize::try_from(raw)
                .map_err(|_| EngineError::Parse(format!("WebSocket frame length overflow: {raw}")))?
        }
        _ => unreachable!(),
    };

    if payload_len > max_frame_bytes {
        return Err(EngineError::Parse(format!(
            "WebSocket frame payload {payload_len} exceeds max_frame_bytes {max_frame_bytes}"
        )));
    }

    let mask_len = if masked { 4 } else { 0 };
    let total_wire = pos
        .checked_add(mask_len)
        .and_then(|v| v.checked_add(payload_len))
        .ok_or_else(|| EngineError::Parse("WebSocket frame total length overflow".into()))?;
    if buf.len() < total_wire {
        return Ok(None);
    }

    let masking_key = if masked {
        let k = [buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]];
        pos += 4;
        Some(k)
    } else {
        None
    };

    buf.advance(pos);
    let mut payload_mut = buf.split_to(payload_len);
    if let Some(key) = masking_key {
        for (i, byte) in payload_mut.iter_mut().enumerate() {
            *byte ^= key[i & 3];
        }
    }

    Ok(Some((
        WsFrame {
            fin,
            rsv,
            opcode,
            masked,
            masking_key,
            payload: payload_mut.freeze(),
        },
        total_wire,
    )))
}
