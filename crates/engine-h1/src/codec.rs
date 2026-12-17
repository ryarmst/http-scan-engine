use bytes::Bytes;
use engine_core::{EngineError, ParseAnomaly, Protocol, RawHeader, Target, WireRequest};

/// Determine how an HTTP/1.x response body is framed on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BodyFraming {
    None,
    ContentLength(u64),
    Chunked,
    CloseDelimited,
}

#[derive(Clone, Debug)]
pub struct ParsedHead {
    pub protocol: Protocol,
    pub status_code: Option<u16>,
    pub raw_status_line: Bytes,
    pub headers: Vec<RawHeader>,
    pub header_end_offset: usize,
    pub framing: BodyFraming,
    pub keep_alive: bool,
    pub is_upgrade: bool,
    pub anomalies: Vec<ParseAnomaly>,
}

/// Serialize a `WireRequest` into HTTP/1.x wire bytes respecting `FixupPolicy`.
pub fn serialize_request(req: &WireRequest, target: &Target) -> Result<Bytes, EngineError> {
    req.to_h1_bytes(target)
}

/// Split serialized wire bytes into `(prefix, tail)` for HTTP/1.1 last-byte synchronization.
pub fn split_tail(wire: &Bytes, tail_bytes: usize) -> (Bytes, Bytes) {
    if wire.is_empty() || tail_bytes == 0 {
        return (wire.clone(), Bytes::new());
    }
    let effective_tail = tail_bytes.min(wire.len());
    let split_at = wire.len() - effective_tail;
    (wire.slice(..split_at), wire.slice(split_at..))
}

/// Locate the end of HTTP/1.x headers (`\r\n\r\n` or lenient `\n\n`).
/// Returns `(header_bytes_end_inclusive, non_standard_lf_only)`.
fn find_header_end(buf: &[u8]) -> Option<(usize, bool)> {
    for i in 0..buf.len() {
        if i + 3 < buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some((i + 4, false));
        }
        if i + 1 < buf.len() && &buf[i..i + 2] == b"\n\n" {
            return Some((i + 2, true));
        }
    }
    None
}

/// Leniently parse an HTTP/1.x response head from `buf`.
/// Returns `Ok(None)` when more bytes are needed.
pub fn try_parse_head(buf: &[u8], is_head_request: bool) -> Result<Option<ParsedHead>, EngineError> {
    let Some((header_end, lf_only)) = find_header_end(buf) else {
        if buf.len() > 256 * 1024 {
            return Err(EngineError::Parse(
                "HTTP/1.x response headers exceeded 256 KiB without terminator".into(),
            ));
        }
        return Ok(None);
    };

    let head_slice = &buf[..header_end];
    let mut anomalies = Vec::new();
    if lf_only {
        anomalies.push(ParseAnomaly::NonStandardLineEnding {
            detail: "response headers terminated with LF-only (\\n\\n) instead of CRLF".into(),
        });
    }

    let first_line_end = head_slice
        .iter()
        .position(|&b| b == b'\n')
        .unwrap_or(head_slice.len());
    let raw_status_line_slice = head_slice[..first_line_end]
        .strip_suffix(b"\r")
        .unwrap_or(&head_slice[..first_line_end]);
    let raw_status_line = Bytes::copy_from_slice(raw_status_line_slice);

    let (protocol, status_code, headers) = parse_status_and_headers(
        head_slice,
        raw_status_line_slice,
        &mut anomalies,
    );

    // Inspect framing headers and detect RFC conflicts (crucial for smuggling/differential tests).
    let mut cl_values: Vec<String> = Vec::new();
    let mut has_chunked = false;
    let mut has_te = false;
    let mut conn_close = false;
    let mut conn_keep_alive = false;

    for h in &headers {
        if h.name_eq_ignore_ascii_case(b"content-length") {
            cl_values.push(h.value_str_lossy().trim().to_string());
        } else if h.name_eq_ignore_ascii_case(b"transfer-encoding") {
            has_te = true;
            if h.value_str_lossy().to_ascii_lowercase().contains("chunked") {
                has_chunked = true;
            }
        } else if h.name_eq_ignore_ascii_case(b"connection") {
            let v = h.value_str_lossy().to_ascii_lowercase();
            if v.split(',').any(|t| t.trim() == "close") {
                conn_close = true;
            }
            if v.split(',').any(|t| t.trim() == "keep-alive") {
                conn_keep_alive = true;
            }
        }
    }

    if cl_values.len() > 1 {
        anomalies.push(ParseAnomaly::DuplicateContentLength {
            values: cl_values.clone(),
        });
    }
    if has_te && !cl_values.is_empty() {
        anomalies.push(ParseAnomaly::ConflictingTransferEncodingAndContentLength);
    }

    let is_upgrade = status_code == Some(101);
    let no_body_status = matches!(status_code, Some(100..=199) | Some(204) | Some(304));
    let framing = if is_head_request || no_body_status {
        BodyFraming::None
    } else if has_chunked {
        BodyFraming::Chunked
    } else if let Some(first_cl) = cl_values.first() {
        match first_cl.parse::<u64>() {
            Ok(n) => BodyFraming::ContentLength(n),
            Err(_) => {
                anomalies.push(ParseAnomaly::HeaderParseWarning {
                    detail: format!("invalid Content-Length value: '{first_cl}'"),
                });
                BodyFraming::CloseDelimited
            }
        }
    } else {
        BodyFraming::CloseDelimited
    };

    let keep_alive = match framing {
        BodyFraming::CloseDelimited => false,
        _ if conn_close => false,
        _ if conn_keep_alive => true,
        _ => protocol == Protocol::Http1_1,
    };

    Ok(Some(ParsedHead {
        protocol,
        status_code,
        raw_status_line,
        headers,
        header_end_offset: header_end,
        framing,
        keep_alive,
        is_upgrade,
        anomalies,
    }))
}

fn parse_status_and_headers(
    head_slice: &[u8],
    raw_status_line: &[u8],
    anomalies: &mut Vec<ParseAnomaly>,
) -> (Protocol, Option<u16>, Vec<RawHeader>) {
    let mut header_slots = [httparse::EMPTY_HEADER; 128];
    let mut resp = httparse::Response::new(&mut header_slots);
    if let Ok(httparse::Status::Complete(_)) = resp.parse(head_slice) {
        let protocol = match resp.version {
            Some(0) => Protocol::Http1_0,
            _ => Protocol::Http1_1,
        };
        let headers = resp
            .headers
            .iter()
            .map(|h| {
                RawHeader::new(
                    Bytes::copy_from_slice(h.name.as_bytes()),
                    Bytes::copy_from_slice(h.value),
                )
            })
            .collect();
        return (protocol, resp.code, headers);
    }

    // Tolerant fallback parser so malformed responses still produce a usable WireResponse + anomalies.
    let status_str = String::from_utf8_lossy(raw_status_line);
    let mut parts = status_str.split_whitespace();
    let proto_tok = parts.next().unwrap_or("");
    let protocol = if proto_tok.eq_ignore_ascii_case("HTTP/1.0") {
        Protocol::Http1_0
    } else {
        if !proto_tok.eq_ignore_ascii_case("HTTP/1.1") {
            anomalies.push(ParseAnomaly::MalformedStatusLine {
                raw: status_str.to_string(),
            });
        }
        Protocol::Http1_1
    };
    let status_code = parts.next().and_then(|s| s.parse::<u16>().ok());
    if status_code.is_none() {
        anomalies.push(ParseAnomaly::MalformedStatusLine {
            raw: status_str.to_string(),
        });
    }

    let mut headers = Vec::new();
    let mut lines = head_slice.split(|&b| b == b'\n');
    let _ = lines.next(); // skip status line
    for raw_line in lines {
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        if line.is_empty() {
            break;
        }
        if let Some(colon) = line.iter().position(|&b| b == b':') {
            let name = &line[..colon];
            let mut val = &line[colon + 1..];
            while let Some((&first, rest)) = val.split_first() {
                if first == b' ' || first == b'\t' {
                    val = rest;
                } else {
                    break;
                }
            }
            headers.push(RawHeader::new(
                Bytes::copy_from_slice(name),
                Bytes::copy_from_slice(val),
            ));
        } else {
            anomalies.push(ParseAnomaly::HeaderParseWarning {
                detail: format!("malformed header line without colon: '{}'", String::from_utf8_lossy(line)),
            });
        }
    }

    (protocol, status_code, headers)
}

/// Incremental sans-IO HTTP/1.1 chunked transfer decoder supporting chunk extensions and trailers.
#[derive(Debug)]
pub struct ChunkedDecoder {
    state: ChunkState,
    trailers: Vec<RawHeader>,
    anomalies: Vec<ParseAnomaly>,
}

#[derive(Debug)]
enum ChunkState {
    ReadSizeLine,
    ReadData { remaining: usize },
    ReadDataCrlf,
    ReadTrailers,
    Done,
}

#[derive(Debug)]
pub enum ChunkStep {
    NeedMore,
    Data(Vec<u8>),
    Done {
        trailers: Vec<RawHeader>,
        anomalies: Vec<ParseAnomaly>,
    },
}

impl Default for ChunkedDecoder {
    fn default() -> Self {
        Self::new()
    }
}

impl ChunkedDecoder {
    pub fn new() -> Self {
        Self {
            state: ChunkState::ReadSizeLine,
            trailers: Vec::new(),
            anomalies: Vec::new(),
        }
    }

    /// Advance decoding, consuming bytes from the front of `buf`.
    pub fn decode(&mut self, buf: &mut bytes::BytesMut) -> Result<ChunkStep, EngineError> {
        use bytes::Buf;

        loop {
            match self.state {
                ChunkState::ReadSizeLine => {
                    let Some(nl) = buf.iter().position(|&b| b == b'\n') else {
                        return Ok(ChunkStep::NeedMore);
                    };
                    let line = buf.split_to(nl + 1);
                    let trimmed = line
                        .strip_suffix(b"\n")
                        .unwrap_or(&line);
                    let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
                    // Ignore chunk extensions (`;...`)
                    let size_part = trimmed
                        .split(|&b| b == b';')
                        .next()
                        .unwrap_or(b"");
                    let size_str = std::str::from_utf8(size_part).unwrap_or("").trim();
                    let size = usize::from_str_radix(size_str, 16).map_err(|_| {
                        EngineError::Parse(format!("invalid chunk size line: '{size_str}'"))
                    })?;
                    if size == 0 {
                        self.state = ChunkState::ReadTrailers;
                    } else {
                        self.state = ChunkState::ReadData { remaining: size };
                    }
                }
                ChunkState::ReadData { remaining } => {
                    if buf.is_empty() {
                        return Ok(ChunkStep::NeedMore);
                    }
                    let take = remaining.min(buf.len());
                    let data = buf.split_to(take).to_vec();
                    let left = remaining - take;
                    if left == 0 {
                        self.state = ChunkState::ReadDataCrlf;
                    } else {
                        self.state = ChunkState::ReadData { remaining: left };
                    }
                    return Ok(ChunkStep::Data(data));
                }
                ChunkState::ReadDataCrlf => {
                    if buf.len() < 2 {
                        if buf.first() == Some(&b'\n') {
                            buf.advance(1);
                            self.anomalies.push(ParseAnomaly::NonStandardLineEnding {
                                detail: "LF-only terminator after chunk data".into(),
                            });
                            self.state = ChunkState::ReadSizeLine;
                            continue;
                        }
                        return Ok(ChunkStep::NeedMore);
                    }
                    if &buf[..2] == b"\r\n" {
                        buf.advance(2);
                    } else if buf[0] == b'\n' {
                        buf.advance(1);
                        self.anomalies.push(ParseAnomaly::NonStandardLineEnding {
                            detail: "LF-only terminator after chunk data".into(),
                        });
                    } else {
                        self.anomalies.push(ParseAnomaly::InvalidChunkedEncoding {
                            detail: "missing CRLF after chunk payload".into(),
                        });
                    }
                    self.state = ChunkState::ReadSizeLine;
                }
                ChunkState::ReadTrailers => {
                    let Some(nl) = buf.iter().position(|&b| b == b'\n') else {
                        return Ok(ChunkStep::NeedMore);
                    };
                    let line = buf.split_to(nl + 1);
                    let trimmed = line.strip_suffix(b"\n").unwrap_or(&line);
                    let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
                    if trimmed.is_empty() {
                        self.state = ChunkState::Done;
                        return Ok(ChunkStep::Done {
                            trailers: std::mem::take(&mut self.trailers),
                            anomalies: std::mem::take(&mut self.anomalies),
                        });
                    }
                    if let Some(colon) = trimmed.iter().position(|&b| b == b':') {
                        let name = &trimmed[..colon];
                        let mut val = &trimmed[colon + 1..];
                        while let Some((&first, rest)) = val.split_first() {
                            if first == b' ' || first == b'\t' {
                                val = rest;
                            } else {
                                break;
                            }
                        }
                        self.trailers.push(RawHeader::new(
                            Bytes::copy_from_slice(name),
                            Bytes::copy_from_slice(val),
                        ));
                    }
                }
                ChunkState::Done => {
                    return Ok(ChunkStep::Done {
                        trailers: Vec::new(),
                        anomalies: Vec::new(),
                    });
                }
            }
        }
    }
}
