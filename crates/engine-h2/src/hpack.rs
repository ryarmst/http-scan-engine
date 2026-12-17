//! Sans-IO RFC 7541 HPACK encoder and decoder supporting both compliant compression
//! and non-RFC raw header bytes (uppercase, duplicate, arbitrary pseudo-headers).

use std::collections::VecDeque;

use bytes::{BufMut, Bytes, BytesMut};
use engine_core::{EngineError, HpackEncodingPolicy, HpackField, RawHeader};

use crate::huffman;

/// RFC 7541 Appendix A Static Table (1-indexed; slot 0 is unused).
const STATIC_TABLE: [(&[u8], &[u8]); 61] = [
    (b":authority", b""),
    (b":method", b"GET"),
    (b":method", b"POST"),
    (b":path", b"/"),
    (b":path", b"/index.html"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"200"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"304"),
    (b":status", b"400"),
    (b":status", b"404"),
    (b":status", b"500"),
    (b"accept-charset", b""),
    (b"accept-encoding", b"gzip, deflate"),
    (b"accept-language", b""),
    (b"accept-ranges", b""),
    (b"accept", b""),
    (b"access-control-allow-origin", b""),
    (b"age", b""),
    (b"allow", b""),
    (b"authorization", b""),
    (b"cache-control", b""),
    (b"content-disposition", b""),
    (b"content-encoding", b""),
    (b"content-language", b""),
    (b"content-length", b""),
    (b"content-location", b""),
    (b"content-range", b""),
    (b"content-type", b""),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"expect", b""),
    (b"expires", b""),
    (b"from", b""),
    (b"host", b""),
    (b"if-match", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"if-range", b""),
    (b"if-unmodified-since", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"max-forwards", b""),
    (b"proxy-authenticate", b""),
    (b"proxy-authorization", b""),
    (b"range", b""),
    (b"referer", b""),
    (b"refresh", b""),
    (b"retry-after", b""),
    (b"server", b""),
    (b"set-cookie", b""),
    (b"strict-transport-security", b""),
    (b"transfer-encoding", b""),
    (b"user-agent", b""),
    (b"vary", b""),
    (b"via", b""),
    (b"www-authenticate", b""),
];

#[derive(Clone, Debug)]
struct DynamicTable {
    entries: VecDeque<(Bytes, Bytes)>,
    size: usize,
    max_size: usize,
}

impl DynamicTable {
    fn new(max_size: usize) -> Self {
        Self {
            entries: VecDeque::new(),
            size: 0,
            max_size,
        }
    }

    fn set_max_size(&mut self, new_max: usize) {
        self.max_size = new_max;
        self.evict();
    }

    fn insert(&mut self, name: Bytes, value: Bytes) {
        let entry_size = name.len() + value.len() + 32;
        if entry_size > self.max_size {
            self.entries.clear();
            self.size = 0;
            return;
        }
        self.entries.push_front((name, value));
        self.size += entry_size;
        self.evict();
    }

    fn evict(&mut self) {
        while self.size > self.max_size {
            if let Some((n, v)) = self.entries.pop_back() {
                self.size -= n.len() + v.len() + 32;
            } else {
                self.size = 0;
                break;
            }
        }
    }

    fn get(&self, idx_zero_based: usize) -> Option<(&Bytes, &Bytes)> {
        self.entries.get(idx_zero_based).map(|(n, v)| (n, v))
    }
}

/// Stateful RFC 7541 HPACK encoder.
#[derive(Clone, Debug)]
pub struct HpackEncoder {
    dynamic: DynamicTable,
    pending_size_update: Option<usize>,
}

impl Default for HpackEncoder {
    fn default() -> Self {
        Self::new(4096)
    }
}

impl HpackEncoder {
    pub fn new(max_table_size: usize) -> Self {
        Self {
            dynamic: DynamicTable::new(max_table_size),
            pending_size_update: None,
        }
    }

    pub fn set_max_table_size(&mut self, new_max: usize) {
        if new_max != self.dynamic.max_size {
            self.dynamic.set_max_size(new_max);
            self.pending_size_update = Some(new_max);
        }
    }

    /// Encode a list of `HpackField`s into an HPACK header block respecting `policy`.
    /// Never rejects non-RFC header names/values so callers can test raw wire behavior.
    pub fn encode(
        &mut self,
        fields: &[HpackField],
        policy: HpackEncodingPolicy,
        dst: &mut BytesMut,
    ) {
        if let Some(new_sz) = self.pending_size_update.take() {
            encode_int(new_sz, 5, 0x20, dst);
        }

        let use_huffman = !matches!(policy, HpackEncodingPolicy::NoHuffman);

        for f in fields {
            match policy {
                HpackEncodingPolicy::LiteralNeverIndexed => {
                    encode_int(0, 4, 0x10, dst);
                    encode_string(&f.name, use_huffman, dst);
                    encode_string(&f.value, use_huffman, dst);
                    continue;
                }
                HpackEncodingPolicy::LiteralWithoutIndexing => {
                    encode_int(0, 4, 0x00, dst);
                    encode_string(&f.name, use_huffman, dst);
                    encode_string(&f.value, use_huffman, dst);
                    continue;
                }
                HpackEncodingPolicy::Standard | HpackEncodingPolicy::NoHuffman => {}
            }

            if f.never_index {
                if let Some(name_idx) = self.find_name_only(&f.name) {
                    encode_int(name_idx, 4, 0x10, dst);
                } else {
                    encode_int(0, 4, 0x10, dst);
                    encode_string(&f.name, use_huffman, dst);
                }
                encode_string(&f.value, use_huffman, dst);
                continue;
            }

            if let Some(exact_idx) = self.find_exact(&f.name, &f.value) {
                // Indexed Header Field Representation (1xxxxxxx)
                encode_int(exact_idx, 7, 0x80, dst);
            } else if let Some(name_idx) = self.find_name_only(&f.name) {
                // Literal Header Field with Incremental Indexing — Indexed Name (01xxxxxx)
                encode_int(name_idx, 6, 0x40, dst);
                encode_string(&f.value, use_huffman, dst);
                self.dynamic.insert(f.name.clone(), f.value.clone());
            } else {
                // Literal Header Field with Incremental Indexing — New Name (01000000)
                encode_int(0, 6, 0x40, dst);
                encode_string(&f.name, use_huffman, dst);
                encode_string(&f.value, use_huffman, dst);
                self.dynamic.insert(f.name.clone(), f.value.clone());
            }
        }
    }

    fn find_exact(&self, name: &[u8], value: &[u8]) -> Option<usize> {
        for (i, &(sn, sv)) in STATIC_TABLE.iter().enumerate() {
            if sn == name && sv == value {
                return Some(i + 1);
            }
        }
        for (i, (dn, dv)) in self.dynamic.entries.iter().enumerate() {
            if dn.as_ref() == name && dv.as_ref() == value {
                return Some(STATIC_TABLE.len() + 1 + i);
            }
        }
        None
    }

    fn find_name_only(&self, name: &[u8]) -> Option<usize> {
        for (i, &(sn, _)) in STATIC_TABLE.iter().enumerate() {
            if sn == name {
                return Some(i + 1);
            }
        }
        for (i, (dn, _)) in self.dynamic.entries.iter().enumerate() {
            if dn.as_ref() == name {
                return Some(STATIC_TABLE.len() + 1 + i);
            }
        }
        None
    }
}

/// Stateful RFC 7541 HPACK decoder.
#[derive(Clone, Debug)]
pub struct HpackDecoder {
    dynamic: DynamicTable,
    max_allowed_table_size: usize,
}

impl Default for HpackDecoder {
    fn default() -> Self {
        Self::new(4096)
    }
}

impl HpackDecoder {
    pub fn new(max_table_size: usize) -> Self {
        Self {
            dynamic: DynamicTable::new(max_table_size),
            max_allowed_table_size: max_table_size,
        }
    }

    pub fn set_max_allowed_table_size(&mut self, max_size: usize) {
        self.max_allowed_table_size = max_size;
        if self.dynamic.max_size > max_size {
            self.dynamic.set_max_size(max_size);
        }
    }

    pub fn decode(&mut self, block: &[u8]) -> Result<Vec<RawHeader>, EngineError> {
        let mut headers = Vec::new();
        let mut pos = 0usize;

        while pos < block.len() {
            let b = block[pos];
            if (b & 0x80) != 0 {
                // Indexed Header Field
                let idx = decode_int(block, &mut pos, 7)?;
                let (name, value) = self.lookup(idx)?;
                headers.push(RawHeader::new(name, value));
            } else if (b & 0x40) != 0 {
                // Literal Header Field with Incremental Indexing
                let idx = decode_int(block, &mut pos, 6)?;
                let name = if idx == 0 {
                    decode_string(block, &mut pos)?
                } else {
                    self.lookup(idx)?.0
                };
                let value = decode_string(block, &mut pos)?;
                self.dynamic.insert(name.clone(), value.clone());
                headers.push(RawHeader::new(name, value));
            } else if (b & 0x20) != 0 {
                // Dynamic Table Size Update
                let new_size = decode_int(block, &mut pos, 5)?;
                if new_size > self.max_allowed_table_size {
                    return Err(EngineError::Parse(format!(
                        "HPACK dynamic table size update {new_size} exceeds limit {}",
                        self.max_allowed_table_size
                    )));
                }
                self.dynamic.set_max_size(new_size);
            } else {
                // Literal Header Field without Indexing (0000xxxx) or Never Indexed (0001xxxx)
                let idx = decode_int(block, &mut pos, 4)?;
                let name = if idx == 0 {
                    decode_string(block, &mut pos)?
                } else {
                    self.lookup(idx)?.0
                };
                let value = decode_string(block, &mut pos)?;
                headers.push(RawHeader::new(name, value));
            }
        }

        Ok(headers)
    }

    fn lookup(&self, idx: usize) -> Result<(Bytes, Bytes), EngineError> {
        if idx == 0 {
            return Err(EngineError::Parse("HPACK index 0 is invalid".into()));
        }
        if idx <= STATIC_TABLE.len() {
            let (n, v) = STATIC_TABLE[idx - 1];
            return Ok((Bytes::from_static(n), Bytes::from_static(v)));
        }
        let dyn_idx = idx - STATIC_TABLE.len() - 1;
        self.dynamic
            .get(dyn_idx)
            .map(|(n, v)| (n.clone(), v.clone()))
            .ok_or_else(|| EngineError::Parse(format!("HPACK dynamic index out of range: {idx}")))
    }
}

fn encode_int(mut value: usize, prefix_bits: u8, prefix_mask: u8, dst: &mut BytesMut) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if value < max_prefix {
        dst.put_u8(prefix_mask | (value as u8));
    } else {
        dst.put_u8(prefix_mask | (max_prefix as u8));
        value -= max_prefix;
        while value >= 128 {
            dst.put_u8(((value & 0x7f) as u8) | 0x80);
            value >>= 7;
        }
        dst.put_u8(value as u8);
    }
}

fn decode_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<usize, EngineError> {
    if *pos >= buf.len() {
        return Err(EngineError::Parse("unexpected EOF decoding HPACK int".into()));
    }
    let max_prefix = (1usize << prefix_bits) - 1;
    let mut value = (buf[*pos] as usize) & max_prefix;
    *pos += 1;
    if value < max_prefix {
        return Ok(value);
    }
    let mut shift = 0u32;
    loop {
        if *pos >= buf.len() {
            return Err(EngineError::Parse(
                "unexpected EOF decoding multi-byte HPACK int".into(),
            ));
        }
        let b = buf[*pos];
        *pos += 1;
        let part = ((b & 0x7f) as usize)
            .checked_shl(shift)
            .ok_or_else(|| EngineError::Parse("HPACK integer overflow".into()))?;
        value = value
            .checked_add(part)
            .ok_or_else(|| EngineError::Parse("HPACK integer overflow".into()))?;
        if (b & 0x80) == 0 {
            return Ok(value);
        }
        shift += 7;
        if shift > 28 {
            return Err(EngineError::Parse("HPACK integer too large".into()));
        }
    }
}

fn encode_string(data: &[u8], allow_huffman: bool, dst: &mut BytesMut) {
    if allow_huffman && huffman::encoded_len(data) < data.len() {
        let encoded = huffman::encode(data);
        encode_int(encoded.len(), 7, 0x80, dst);
        dst.put_slice(&encoded);
    } else {
        encode_int(data.len(), 7, 0x00, dst);
        dst.put_slice(data);
    }
}

fn decode_string(buf: &[u8], pos: &mut usize) -> Result<Bytes, EngineError> {
    if *pos >= buf.len() {
        return Err(EngineError::Parse(
            "unexpected EOF decoding HPACK string".into(),
        ));
    }
    let huffman_flag = (buf[*pos] & 0x80) != 0;
    let len = decode_int(buf, pos, 7)?;
    if *pos + len > buf.len() {
        return Err(EngineError::Parse(format!(
            "HPACK string length {len} exceeds remaining {} bytes",
            buf.len() - *pos
        )));
    }
    let raw = &buf[*pos..*pos + len];
    *pos += len;
    if huffman_flag {
        Ok(Bytes::from(huffman::decode(raw)?))
    } else {
        Ok(Bytes::copy_from_slice(raw))
    }
}
