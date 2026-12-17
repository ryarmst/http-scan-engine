//! RFC 9204 QPACK Field Section encoder/decoder operating on raw `Vec<(Bytes, Bytes)>`.
//!
//! Uses zero-blocking static + literal encoding (`Required Insert Count = 0`, `Delta Base = 0`)
//! with the complete 99-entry RFC 9204 Appendix A static table and RFC 7541 Appendix B Huffman
//! coding, while preserving non-RFC raw header bytes, ordering, and casing.

use bytes::{BufMut, Bytes, BytesMut};
use engine_core::{EngineError, HpackEncodingPolicy, HpackField};
use engine_h2::huffman;

/// Complete RFC 9204 Appendix A Static Table (indices 0..=98).
pub const QPACK_STATIC_TABLE: &[(&[u8], &[u8])] = &[
    (b":authority", b""),                                                    // 0
    (b":path", b"/"),                                                        // 1
    (b"age", b"0"),                                                          // 2
    (b"content-disposition", b""),                                           // 3
    (b"content-length", b"0"),                                               // 4
    (b"cookie", b""),                                                        // 5
    (b"date", b""),                                                          // 6
    (b"etag", b""),                                                          // 7
    (b"if-modified-since", b""),                                             // 8
    (b"if-none-match", b""),                                                 // 9
    (b"last-modified", b""),                                                 // 10
    (b"link", b""),                                                          // 11
    (b"location", b""),                                                      // 12
    (b"referer", b""),                                                       // 13
    (b"set-cookie", b""),                                                    // 14
    (b":method", b"CONNECT"),                                                // 15
    (b":method", b"DELETE"),                                                 // 16
    (b":method", b"GET"),                                                    // 17
    (b":method", b"HEAD"),                                                   // 18
    (b":method", b"OPTIONS"),                                                // 19
    (b":method", b"POST"),                                                   // 20
    (b":method", b"PUT"),                                                    // 21
    (b":scheme", b"http"),                                                   // 22
    (b":scheme", b"https"),                                                  // 23
    (b":status", b"103"),                                                    // 24
    (b":status", b"200"),                                                    // 25
    (b":status", b"304"),                                                    // 26
    (b":status", b"404"),                                                    // 27
    (b":status", b"503"),                                                    // 28
    (b"accept", b"*/*"),                                                     // 29
    (b"accept", b"application/dns-message"),                                 // 30
    (b"accept-encoding", b"gzip, deflate, br"),                              // 31
    (b"accept-ranges", b"bytes"),                                            // 32
    (b"access-control-allow-headers", b"cache-control"),                     // 33
    (b"access-control-allow-headers", b"content-type"),                      // 34
    (b"access-control-allow-origin", b"*"),                                  // 35
    (b"cache-control", b"max-age=0"),                                        // 36
    (b"cache-control", b"max-age=2592000"),                                  // 37
    (b"cache-control", b"max-age=604800"),                                   // 38
    (b"cache-control", b"no-cache"),                                         // 39
    (b"cache-control", b"no-store"),                                         // 40
    (b"cache-control", b"public, max-age=31536000"),                         // 41
    (b"content-encoding", b"br"),                                            // 42
    (b"content-encoding", b"gzip"),                                          // 43
    (b"content-type", b"application/dns-message"),                           // 44
    (b"content-type", b"application/javascript"),                            // 45
    (b"content-type", b"application/json"),                                  // 46
    (b"content-type", b"application/x-www-form-urlencoded"),                 // 47
    (b"content-type", b"image/gif"),                                         // 48
    (b"content-type", b"image/jpeg"),                                        // 49
    (b"content-type", b"image/png"),                                         // 50
    (b"content-type", b"text/css"),                                          // 51
    (b"content-type", b"text/html; charset=utf-8"),                          // 52
    (b"content-type", b"text/plain"),                                        // 53
    (b"content-type", b"text/plain;charset=utf-8"),                          // 54
    (b"range", b"bytes=0-"),                                                 // 55
    (b"strict-transport-security", b"max-age=31536000"),                     // 56
    (b"strict-transport-security", b"max-age=31536000; includesubdomains"),  // 57
    (
        b"strict-transport-security",
        b"max-age=31536000; includesubdomains; preload",
    ),                                                                       // 58
    (b"vary", b"accept-encoding"),                                           // 59
    (b"vary", b"origin"),                                                    // 60
    (b"x-content-type-options", b"nosniff"),                                 // 61
    (b"x-xss-protection", b"1; mode=block"),                                 // 62
    (b":status", b"100"),                                                    // 63
    (b":status", b"204"),                                                    // 64
    (b":status", b"206"),                                                    // 65
    (b":status", b"302"),                                                    // 66
    (b":status", b"400"),                                                    // 67
    (b":status", b"403"),                                                    // 68
    (b":status", b"421"),                                                    // 69
    (b":status", b"425"),                                                    // 70
    (b":status", b"500"),                                                    // 71
    (b"accept-language", b""),                                               // 72
    (b"access-control-allow-credentials", b"FALSE"),                         // 73
    (b"access-control-allow-credentials", b"TRUE"),                          // 74
    (b"access-control-allow-headers", b"*"),                                 // 75
    (b"access-control-allow-methods", b"get"),                               // 76
    (b"access-control-allow-methods", b"get, post, options"),                // 77
    (b"access-control-allow-methods", b"options"),                           // 78
    (b"access-control-expose-headers", b"content-length"),                   // 79
    (b"access-control-request-headers", b"content-type"),                    // 80
    (b"access-control-request-method", b"get"),                              // 81
    (b"access-control-request-method", b"post"),                             // 82
    (b"alt-svc", b"clear"),                                                  // 83
    (b"authorization", b""),                                                 // 84
    (
        b"content-security-policy",
        b"script-src 'none'; object-src 'none'; base-uri 'none'",
    ),                                                                       // 85
    (b"early-data", b"1"),                                                   // 86
    (b"expect-ct", b""),                                                     // 87
    (b"forwarded", b""),                                                     // 88
    (b"if-range", b""),                                                      // 89
    (b"origin", b""),                                                        // 90
    (b"purpose", b"prefetch"),                                               // 91
    (b"server", b""),                                                        // 92
    (b"timing-allow-origin", b"*"),                                          // 93
    (b"upgrade-insecure-requests", b"1"),                                    // 94
    (b"user-agent", b""),                                                    // 95
    (b"x-forwarded-for", b""),                                               // 96
    (b"x-frame-options", b"deny"),                                           // 97
    (b"x-frame-options", b"sameorigin"),                                     // 98
];

/// Encode a QPACK field section (`Required Insert Count = 0`, `Delta Base = 0`) from raw fields.
pub fn encode_qpack_fields(
    fields: &[HpackField],
    policy: HpackEncodingPolicy,
    out: &mut BytesMut,
) {
    // Encoded Field Section Prefix (RFC 9204 Section 4.5.1):
    // Required Insert Count = 0 (8-bit int) + S=0, Delta Base = 0 (7-bit int).
    out.put_u8(0x00);
    out.put_u8(0x00);

    let use_huffman = !matches!(policy, HpackEncodingPolicy::NoHuffman);
    let allow_static_index = matches!(policy, HpackEncodingPolicy::Standard);

    for f in fields {
        if allow_static_index && !f.never_index {
            if let Some(idx) = find_static_exact(&f.name, &f.value) {
                // Indexed Field Line (Static): 1 1 NameIndex(6+)
                encode_prefixed_int(idx, 6, 0xC0, out);
                continue;
            }
            if let Some(name_idx) = find_static_name(&f.name) {
                // Literal Field Line With Name Reference (Static): 0 1 N T=1 NameIndex(4+)
                let prefix = if f.never_index { 0x70 } else { 0x50 };
                encode_prefixed_int(name_idx, 4, prefix, out);
                encode_qpack_string(&f.value, 7, 0x00, use_huffman, out);
                continue;
            }
        }

        // Literal Field Line With Literal Name: 0 0 1 N H NameLen(3+) Name H ValueLen(7+) Value
        let n_bit = if f.never_index || matches!(policy, HpackEncodingPolicy::LiteralNeverIndexed) {
            0x10
        } else {
            0x00
        };
        encode_qpack_string(&f.name, 3, 0x20 | n_bit, use_huffman, out);
        encode_qpack_string(&f.value, 7, 0x00, use_huffman, out);
    }
}

/// Decode a QPACK field section (RFC 9204 Section 4.5) into raw `(name, value)` pairs.
/// Supports static-table and literal representations (`Required Insert Count == 0`).
pub fn decode_qpack_fields(input: &[u8]) -> Result<Vec<(Bytes, Bytes)>, EngineError> {
    if input.len() < 2 {
        return Err(EngineError::Parse("QPACK field section too short".into()));
    }
    let mut pos = 0;
    let (ric, n1) = decode_prefixed_int(&input[pos..], 8)?;
    pos += n1;
    let (_delta_base, n2) = decode_prefixed_int(&input[pos..], 7)?;
    pos += n2;

    if ric != 0 {
        return Err(EngineError::Parse(format!(
            "server sent non-zero QPACK Required Insert Count ({ric}) despite SETTINGS_QPACK_MAX_TABLE_CAPACITY=0"
        )));
    }

    let mut out = Vec::new();
    while pos < input.len() {
        let b = input[pos];
        if (b & 0x80) != 0 {
            // Indexed Field Line: 1 T Index(6+)
            let is_static = (b & 0x40) != 0;
            let (idx, n) = decode_prefixed_int(&input[pos..], 6)?;
            pos += n;
            if !is_static {
                return Err(EngineError::Parse(
                    "dynamic QPACK index received with table capacity 0".into(),
                ));
            }
            let &(name, val) = QPACK_STATIC_TABLE.get(idx).ok_or_else(|| {
                EngineError::Parse(format!("QPACK static index out of range: {idx}"))
            })?;
            out.push((Bytes::from_static(name), Bytes::from_static(val)));
        } else if (b & 0x40) != 0 {
            // Literal Field Line With Name Reference: 0 1 N T NameIndex(4+)
            let is_static = (b & 0x10) != 0;
            let (idx, n) = decode_prefixed_int(&input[pos..], 4)?;
            pos += n;
            if !is_static {
                return Err(EngineError::Parse(
                    "dynamic QPACK name ref received with table capacity 0".into(),
                ));
            }
            let &(name, _) = QPACK_STATIC_TABLE.get(idx).ok_or_else(|| {
                EngineError::Parse(format!("QPACK static name ref out of range: {idx}"))
            })?;
            let (val, vn) = decode_qpack_string(&input[pos..], 7)?;
            pos += vn;
            out.push((Bytes::from_static(name), val));
        } else if (b & 0x20) != 0 {
            // Literal Field Line With Literal Name: 0 0 1 N H NameLen(3+) Name H ValueLen(7+) Value
            let (name, nn) = decode_qpack_string(&input[pos..], 3)?;
            pos += nn;
            let (val, vn) = decode_qpack_string(&input[pos..], 7)?;
            pos += vn;
            out.push((name, val));
        } else {
            // 0001xxxx (Indexed Field Line With Post-Base Index) or 0000xxxx (Literal With Post-Base Name Ref)
            return Err(EngineError::Parse(format!(
                "post-base dynamic QPACK field line (0x{b:02x}) received with table capacity 0"
            )));
        }
    }

    Ok(out)
}

fn find_static_exact(name: &[u8], value: &[u8]) -> Option<usize> {
    QPACK_STATIC_TABLE
        .iter()
        .position(|&(n, v)| n == name && v == value)
}

fn find_static_name(name: &[u8]) -> Option<usize> {
    QPACK_STATIC_TABLE.iter().position(|&(n, _)| n == name)
}

fn encode_prefixed_int(mut value: usize, prefix_bits: u8, mask: u8, out: &mut BytesMut) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if value < max_prefix {
        out.put_u8(mask | (value as u8));
        return;
    }
    out.put_u8(mask | (max_prefix as u8));
    value -= max_prefix;
    while value >= 128 {
        out.put_u8(((value & 0x7F) as u8) | 0x80);
        value >>= 7;
    }
    out.put_u8(value as u8);
}

fn decode_prefixed_int(input: &[u8], prefix_bits: u8) -> Result<(usize, usize), EngineError> {
    if input.is_empty() {
        return Err(EngineError::Parse("unexpected EOF decoding QPACK int".into()));
    }
    let max_prefix = (1usize << prefix_bits) - 1;
    let mut val = (input[0] as usize) & max_prefix;
    if val < max_prefix {
        return Ok((val, 1));
    }
    let mut pos = 1;
    let mut m = 0usize;
    loop {
        let b = *input
            .get(pos)
            .ok_or_else(|| EngineError::Parse("truncated QPACK varint".into()))?;
        pos += 1;
        let add = ((b & 0x7F) as usize)
            .checked_shl(m as u32)
            .ok_or_else(|| EngineError::Parse("QPACK int shift overflow".into()))?;
        val = val
            .checked_add(add)
            .ok_or_else(|| EngineError::Parse("QPACK int overflow".into()))?;
        if (b & 0x80) == 0 {
            break;
        }
        m += 7;
        if m > 28 {
            return Err(EngineError::Parse("QPACK int too large".into()));
        }
    }
    Ok((val, pos))
}

fn encode_qpack_string(
    raw: &[u8],
    len_prefix_bits: u8,
    base_mask: u8,
    use_huffman: bool,
    out: &mut BytesMut,
) {
    let h_bit = 1u8 << len_prefix_bits;
    if use_huffman {
        let enc = huffman::encode(raw);
        if enc.len() < raw.len() {
            encode_prefixed_int(enc.len(), len_prefix_bits, base_mask | h_bit, out);
            out.extend_from_slice(&enc);
            return;
        }
    }
    encode_prefixed_int(raw.len(), len_prefix_bits, base_mask, out);
    out.extend_from_slice(raw);
}

fn decode_qpack_string(input: &[u8], len_prefix_bits: u8) -> Result<(Bytes, usize), EngineError> {
    if input.is_empty() {
        return Err(EngineError::Parse("unexpected EOF decoding QPACK string".into()));
    }
    let h_bit = 1u8 << len_prefix_bits;
    let is_huffman = (input[0] & h_bit) != 0;
    let (len, n) = decode_prefixed_int(input, len_prefix_bits)?;
    let end = n
        .checked_add(len)
        .ok_or_else(|| EngineError::Parse("QPACK string length overflow".into()))?;
    let slice = input
        .get(n..end)
        .ok_or_else(|| EngineError::Parse("truncated QPACK string".into()))?;
    let data = if is_huffman {
        Bytes::from(huffman::decode(slice)?)
    } else {
        Bytes::copy_from_slice(slice)
    };
    Ok((data, end))
}
