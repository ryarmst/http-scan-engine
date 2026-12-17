//! Sans-IO HTTP/2 binary framing codec (RFC 9113) with full support for arbitrary raw frames.

use bytes::{Buf, BufMut, Bytes, BytesMut};
use engine_core::{EngineError, RawFrame, RawFramePayload};

use crate::hpack::HpackEncoder;

/// HTTP/2 client connection preface (24 bytes).
pub const CLIENT_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

pub mod frame_type {
    pub const DATA: u8 = 0x0;
    pub const HEADERS: u8 = 0x1;
    pub const PRIORITY: u8 = 0x2;
    pub const RST_STREAM: u8 = 0x3;
    pub const SETTINGS: u8 = 0x4;
    pub const PUSH_PROMISE: u8 = 0x5;
    pub const PING: u8 = 0x6;
    pub const GOAWAY: u8 = 0x7;
    pub const WINDOW_UPDATE: u8 = 0x8;
    pub const CONTINUATION: u8 = 0x9;
}

pub mod flags {
    pub const END_STREAM: u8 = 0x01;
    pub const ACK: u8 = 0x01;
    pub const END_HEADERS: u8 = 0x04;
    pub const PADDED: u8 = 0x08;
    pub const PRIORITY: u8 = 0x20;
}

pub mod settings_id {
    pub const HEADER_TABLE_SIZE: u16 = 0x1;
    pub const ENABLE_PUSH: u16 = 0x2;
    pub const MAX_CONCURRENT_STREAMS: u16 = 0x3;
    pub const INITIAL_WINDOW_SIZE: u16 = 0x4;
    pub const MAX_FRAME_SIZE: u16 = 0x5;
    pub const MAX_HEADER_LIST_SIZE: u16 = 0x6;
}

/// 9-byte HTTP/2 frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameHeader {
    pub length: u32,
    pub frame_type: u8,
    pub flags: u8,
    pub stream_id: u32,
}

impl FrameHeader {
    pub fn new(length: u32, frame_type: u8, flags: u8, stream_id: u32) -> Self {
        Self {
            length,
            frame_type,
            flags,
            stream_id: stream_id & 0x7fff_ffff,
        }
    }

    pub fn encode(&self, dst: &mut BytesMut) {
        let len = self.length & 0x00ff_ffff;
        dst.put_u8(((len >> 16) & 0xff) as u8);
        dst.put_u8(((len >> 8) & 0xff) as u8);
        dst.put_u8((len & 0xff) as u8);
        dst.put_u8(self.frame_type);
        dst.put_u8(self.flags);
        dst.put_u32(self.stream_id & 0x7fff_ffff);
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 9 {
            return None;
        }
        let length = ((bytes[0] as u32) << 16) | ((bytes[1] as u32) << 8) | (bytes[2] as u32);
        let frame_type = bytes[3];
        let flags = bytes[4];
        let stream_id = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]) & 0x7fff_ffff;
        Some(Self {
            length,
            frame_type,
            flags,
            stream_id,
        })
    }
}

/// Decoded wire-level HTTP/2 frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireFrame {
    pub header: FrameHeader,
    pub payload: Bytes,
}

/// Encode a single raw HTTP/2 frame header + payload into `dst`.
pub fn encode_wire_frame(frame_type: u8, flags: u8, stream_id: u32, payload: &[u8], dst: &mut BytesMut) {
    let hdr = FrameHeader::new(payload.len() as u32, frame_type, flags, stream_id);
    hdr.encode(dst);
    dst.put_slice(payload);
}

/// Attempt to decode the next complete HTTP/2 frame from the front of `buf`.
pub fn try_decode_wire_frame(buf: &mut BytesMut) -> Option<WireFrame> {
    let hdr = FrameHeader::decode(buf)?;
    let total = 9 + hdr.length as usize;
    if buf.len() < total {
        return None;
    }
    buf.advance(9);
    let payload = buf.split_to(hdr.length as usize).freeze();
    Some(WireFrame {
        header: hdr,
        payload,
    })
}

pub fn encode_settings(entries: &[(u16, u32)], dst: &mut BytesMut) {
    let mut payload = BytesMut::with_capacity(entries.len() * 6);
    for &(id, val) in entries {
        payload.put_u16(id);
        payload.put_u32(val);
    }
    encode_wire_frame(frame_type::SETTINGS, 0, 0, &payload, dst);
}

pub fn encode_settings_ack(dst: &mut BytesMut) {
    encode_wire_frame(frame_type::SETTINGS, flags::ACK, 0, &[], dst);
}

pub fn encode_window_update(stream_id: u32, increment: u32, dst: &mut BytesMut) {
    let payload = (increment & 0x7fff_ffff).to_be_bytes();
    encode_wire_frame(frame_type::WINDOW_UPDATE, 0, stream_id, &payload, dst);
}

pub fn encode_ping(opaque: [u8; 8], ack: bool, dst: &mut BytesMut) {
    let fl = if ack { flags::ACK } else { 0 };
    encode_wire_frame(frame_type::PING, fl, 0, &opaque, dst);
}

pub fn encode_rst_stream(stream_id: u32, error_code: u32, dst: &mut BytesMut) {
    encode_wire_frame(frame_type::RST_STREAM, 0, stream_id, &error_code.to_be_bytes(), dst);
}

pub fn encode_goaway(last_stream_id: u32, error_code: u32, debug_data: &[u8], dst: &mut BytesMut) {
    let mut payload = BytesMut::with_capacity(8 + debug_data.len());
    payload.put_u32(last_stream_id & 0x7fff_ffff);
    payload.put_u32(error_code);
    payload.put_slice(debug_data);
    encode_wire_frame(frame_type::GOAWAY, 0, 0, &payload, dst);
}

/// Encode a high-level `RawFrame` (including arbitrary unknown frame types or raw HPACK blocks).
pub fn encode_raw_frame(
    frame: &RawFrame,
    default_stream_id: u32,
    hpack: &mut HpackEncoder,
    dst: &mut BytesMut,
) {
    let sid = frame.stream_id.unwrap_or(default_stream_id);
    match &frame.payload {
        RawFramePayload::Opaque { bytes } => {
            encode_wire_frame(frame.frame_type, frame.flags, sid, bytes, dst);
        }
        RawFramePayload::Headers { fields, encoding } => {
            let mut block = BytesMut::new();
            hpack.encode(fields, *encoding, &mut block);
            encode_wire_frame(frame.frame_type, frame.flags, sid, &block, dst);
        }
        RawFramePayload::Data { bytes } => {
            encode_wire_frame(frame.frame_type, frame.flags, sid, bytes, dst);
        }
        RawFramePayload::Settings { entries } => {
            let mut payload = BytesMut::with_capacity(entries.len() * 6);
            for &(id, val) in entries {
                payload.put_u16(id);
                payload.put_u32(val);
            }
            encode_wire_frame(frame.frame_type, frame.flags, sid, &payload, dst);
        }
        RawFramePayload::WindowUpdate { increment } => {
            let payload = (*increment & 0x7fff_ffff).to_be_bytes();
            encode_wire_frame(frame.frame_type, frame.flags, sid, &payload, dst);
        }
        RawFramePayload::Ping { opaque } => {
            encode_wire_frame(frame.frame_type, frame.flags, sid, opaque, dst);
        }
        RawFramePayload::RstStream { error_code } => {
            encode_wire_frame(frame.frame_type, frame.flags, sid, &error_code.to_be_bytes(), dst);
        }
        RawFramePayload::GoAway {
            last_stream_id,
            error_code,
            debug_data,
        } => {
            let mut payload = BytesMut::with_capacity(8 + debug_data.len());
            payload.put_u32(*last_stream_id & 0x7fff_ffff);
            payload.put_u32(*error_code);
            payload.put_slice(debug_data);
            encode_wire_frame(frame.frame_type, frame.flags, sid, &payload, dst);
        }
    }
}

/// Strip optional `PADDED` and `PRIORITY` fields from a received `HEADERS` frame payload,
/// returning the inner HPACK header block fragment.
pub fn extract_headers_fragment(frame: &WireFrame) -> Result<&[u8], EngineError> {
    let mut data = frame.payload.as_ref();
    let pad_len = if (frame.header.flags & flags::PADDED) != 0 {
        let Some((&p, rest)) = data.split_first() else {
            return Err(EngineError::Parse("PADDED HEADERS frame missing pad length".into()));
        };
        data = rest;
        p as usize
    } else {
        0
    };
    if (frame.header.flags & flags::PRIORITY) != 0 {
        if data.len() < 5 {
            return Err(EngineError::Parse("PRIORITY HEADERS frame too short".into()));
        }
        data = &data[5..];
    }
    if pad_len > data.len() {
        return Err(EngineError::Parse("HEADERS pad length exceeds payload".into()));
    }
    Ok(&data[..data.len() - pad_len])
}

/// Strip optional `PADDED` fields from a received `DATA` frame payload.
pub fn extract_data_payload(frame: &WireFrame) -> Result<&[u8], EngineError> {
    let mut data = frame.payload.as_ref();
    if (frame.header.flags & flags::PADDED) != 0 {
        let Some((&p, rest)) = data.split_first() else {
            return Err(EngineError::Parse("PADDED DATA frame missing pad length".into()));
        };
        data = rest;
        let pad_len = p as usize;
        if pad_len > data.len() {
            return Err(EngineError::Parse("DATA pad length exceeds payload".into()));
        }
        Ok(&data[..data.len() - pad_len])
    } else {
        Ok(data)
    }
}

pub fn decode_settings_entries(payload: &[u8]) -> Vec<(u16, u32)> {
    payload
        .as_chunks::<6>()
        .0
        .iter()
        .map(|c| {
            let id = u16::from_be_bytes([c[0], c[1]]);
            let val = u32::from_be_bytes([c[2], c[3], c[4], c[5]]);
            (id, val)
        })
        .collect()
}
