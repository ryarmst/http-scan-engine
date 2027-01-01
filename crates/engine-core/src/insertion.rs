use base64::Engine as _;
use bytes::Bytes;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;

use crate::multipart::{boundary_of, change_part, MultipartTarget};
use crate::wire::serde_bytes_flex;
use crate::{EngineError, RawHeader, WireRequest};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsertionPoint {
    pub id: String,
    /// Ordered traversal path; each step may decode a nested layer and re-encode outward on write.
    pub path: Vec<LocatorStep>,
    /// How the payload modifies the targeted node (default: Replace).
    #[serde(default)]
    pub operation: InsertionOp,
    /// Optional encoding transforms applied to the raw payload bytes before insertion.
    #[serde(default)]
    pub encoding: Vec<EncodingStep>,
    /// Optional provenance link (e.g. WASMS parameter name).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter_name: Option<String>,
}

impl InsertionPoint {
    pub fn simple(id: impl Into<String>, step: LocatorStep) -> Self {
        Self {
            id: id.into(),
            path: vec![step],
            operation: InsertionOp::Replace,
            encoding: Vec::new(),
            parameter_name: None,
        }
    }

    pub fn chained(id: impl Into<String>, path: Vec<LocatorStep>) -> Self {
        Self {
            id: id.into(),
            path,
            operation: InsertionOp::Replace,
            encoding: Vec::new(),
            parameter_name: None,
        }
    }

    pub fn with_op(mut self, operation: InsertionOp) -> Self {
        self.operation = operation;
        self
    }

    pub fn with_encoding(mut self, encoding: Vec<EncodingStep>) -> Self {
        self.encoding = encoding;
        self
    }

    pub fn with_parameter_name(mut self, name: impl Into<String>) -> Self {
        self.parameter_name = Some(name.into());
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LocatorScope {
    Target,
    Body,
    Raw,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JwtPart {
    Header,
    Payload,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "codec", rename_all = "snake_case")]
pub enum LayerCodec {
    Base64,
    Base64Url,
    UrlEncoded,
    JsonString,
    JwtPart {
        part: JwtPart,
        #[serde(default)]
        re_sign: Option<String>,
    },
    FormUrlEncoded,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum LocatorStep {
    ByteSpan { start: usize, end: usize },
    Marker { token: String },
    PathSegment { name: String },
    QueryParam { name: String, #[serde(default)] occurrence: Option<usize> },
    HeaderValue {
        #[serde(with = "serde_bytes_flex")]
        name: Bytes,
        #[serde(default)]
        occurrence: Option<usize>,
    },
    HeaderName { occurrence: usize },
    CookieValue { name: String },
    JsonPointer { pointer: String },
    FormField { name: String },
    /// A part of a `multipart/form-data` body, by the name of its field.
    MultipartField {
        name: String,
        #[serde(default)]
        part: MultipartTarget,
        /// Which one, if several parts have this name. The first is 0.
        #[serde(default)]
        occurrence: Option<usize>,
    },
    XmlElementPath { path: String },
    GraphQlVariable { name: String },
    GraphQlInlineArg { path: String },
    DelimitedItem { delimiter: String, index: usize },
    DecodeLayer { codec: LayerCodec },
    RegexGroup { scope: LocatorScope, pattern: String, group: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JsonValueMode {
    #[default]
    AsString,
    RawLiteral,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum InsertionOp {
    #[default]
    Replace,
    Append,
    Prepend,
    Delete,
    Duplicate,
    InjectName,
    Json {
        #[serde(default)]
        mode: JsonValueMode,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncodingStep {
    None,
    UrlEncode,
    UrlEncodeAll,
    JsonStringEscape,
    XmlEscape,
    Base64,
    Base64Url,
}

pub fn apply_encodings(input: &[u8], steps: &[EncodingStep]) -> Vec<u8> {
    let mut cur = input.to_vec();
    for step in steps {
        cur = match step {
            EncodingStep::None => cur,
            EncodingStep::UrlEncode => url_encode_bytes(&cur, false),
            EncodingStep::UrlEncodeAll => url_encode_bytes(&cur, true),
            EncodingStep::JsonStringEscape => {
                let s = String::from_utf8_lossy(&cur);
                let serialized = serde_json::to_string(&*s).unwrap_or_else(|_| "\"\"".into());
                // Strip surrounding quotes
                serialized.as_bytes()[1..serialized.len().saturating_sub(1)].to_vec()
            }
            EncodingStep::XmlEscape => {
                let s = String::from_utf8_lossy(&cur);
                let escaped = s
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
                    .replace('"', "&quot;")
                    .replace('\'', "&apos;");
                escaped.into_bytes()
            }
            EncodingStep::Base64 => base64::engine::general_purpose::STANDARD
                .encode(&cur)
                .into_bytes(),
            EncodingStep::Base64Url => base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(&cur)
                .into_bytes(),
        };
    }
    cur
}

fn url_encode_bytes(input: &[u8], all: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() * 3);
    for &b in input {
        let is_unreserved = !all
            && (b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.' || b == b'~');
        if is_unreserved {
            out.push(b);
        } else {
            out.push(b'%');
            let hi = b >> 4;
            let lo = b & 0x0f;
            out.push(if hi < 10 { b'0' + hi } else { b'A' + (hi - 10) });
            out.push(if lo < 10 { b'0' + lo } else { b'A' + (lo - 10) });
        }
    }
    out
}

fn url_decode_bytes(input: &[u8]) -> Result<Vec<u8>, EngineError> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        match input[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < input.len() => {
                let hi = (input[i + 1] as char)
                    .to_digit(16)
                    .ok_or_else(|| EngineError::Insertion("invalid percent-encoding".into()))?;
                let lo = (input[i + 2] as char)
                    .to_digit(16)
                    .ok_or_else(|| EngineError::Insertion("invalid percent-encoding".into()))?;
                out.push(((hi << 4) | lo) as u8);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    Ok(out)
}

fn mutate_bytes(existing: &[u8], payload: &[u8], op: InsertionOp) -> Option<Vec<u8>> {
    match op {
        InsertionOp::Replace | InsertionOp::Json { .. } | InsertionOp::InjectName => {
            Some(payload.to_vec())
        }
        InsertionOp::Append => {
            let mut v = existing.to_vec();
            v.extend_from_slice(payload);
            Some(v)
        }
        InsertionOp::Prepend => {
            let mut v = payload.to_vec();
            v.extend_from_slice(existing);
            Some(v)
        }
        InsertionOp::Delete => None,
        InsertionOp::Duplicate => Some(payload.to_vec()),
    }
}

/// Recursively transform a byte buffer through nested `LocatorStep`s (DecodeLayer, JsonPointer,
/// FormField, DelimitedItem, RegexGroup, ByteSpan, Marker).
fn transform_nested(
    current: &[u8],
    steps: &[LocatorStep],
    payload: &[u8],
    op: InsertionOp,
) -> Result<Option<Vec<u8>>, EngineError> {
    if steps.is_empty() {
        return Ok(mutate_bytes(current, payload, op));
    }

    let (first, rest) = (&steps[0], &steps[1..]);
    match first {
        LocatorStep::DecodeLayer { codec } => match codec {
            LayerCodec::Base64 => {
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(current)
                    .map_err(|e| EngineError::Insertion(format!("base64 decode failed: {e}")))?;
                let updated = transform_nested(&decoded, rest, payload, op)?;
                Ok(updated.map(|b| {
                    base64::engine::general_purpose::STANDARD
                        .encode(b)
                        .into_bytes()
                }))
            }
            LayerCodec::Base64Url => {
                let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(current)
                    .or_else(|_| base64::engine::general_purpose::URL_SAFE.decode(current))
                    .map_err(|e| EngineError::Insertion(format!("base64url decode failed: {e}")))?;
                let updated = transform_nested(&decoded, rest, payload, op)?;
                Ok(updated.map(|b| {
                    base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .encode(b)
                        .into_bytes()
                }))
            }
            LayerCodec::UrlEncoded => {
                let decoded = url_decode_bytes(current)?;
                let updated = transform_nested(&decoded, rest, payload, op)?;
                Ok(updated.map(|b| url_encode_bytes(&b, false)))
            }
            LayerCodec::JsonString => {
                let s: String = serde_json::from_slice(current).map_err(|e| {
                    EngineError::Insertion(format!("json string decode failed: {e}"))
                })?;
                let updated = transform_nested(s.as_bytes(), rest, payload, op)?;
                Ok(updated.map(|b| {
                    let s2 = String::from_utf8_lossy(&b);
                    serde_json::to_vec(&*s2).unwrap_or_default()
                }))
            }
            LayerCodec::FormUrlEncoded => transform_nested(current, rest, payload, op),
            LayerCodec::JwtPart { part, .. } => {
                let s = std::str::from_utf8(current)
                    .map_err(|_| EngineError::Insertion("JWT is not valid UTF-8".into()))?;
                let mut segs: Vec<String> = s.split('.').map(ToOwned::to_owned).collect();
                if segs.len() < 2 {
                    return Err(EngineError::Insertion("malformed JWT".into()));
                }
                let idx = match part {
                    JwtPart::Header => 0,
                    JwtPart::Payload => 1,
                };
                let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(&segs[idx])
                    .map_err(|e| EngineError::Insertion(format!("JWT decode failed: {e}")))?;
                if let Some(updated) = transform_nested(&decoded, rest, payload, op)? {
                    segs[idx] = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(updated);
                }
                Ok(Some(segs.join(".").into_bytes()))
            }
        },
        LocatorStep::JsonPointer { pointer } => {
            if !rest.is_empty() {
                let mut doc: JsonValue = serde_json::from_slice(current)
                    .map_err(|e| EngineError::Insertion(format!("invalid JSON body: {e}")))?;
                let existing = doc
                    .pointer(pointer)
                    .ok_or_else(|| {
                        EngineError::Insertion(format!("JSON pointer not found: {pointer}"))
                    })?
                    .clone();
                let inner_bytes = match &existing {
                    JsonValue::String(s) => s.as_bytes().to_vec(),
                    other => serde_json::to_vec(other).unwrap_or_default(),
                };
                let updated = transform_nested(&inner_bytes, rest, payload, op)?;
                set_json_pointer(&mut doc, pointer, updated, existing.is_string(), op)?;
                let out = serde_json::to_vec(&doc)
                    .map_err(|e| EngineError::Insertion(format!("JSON serialize failed: {e}")))?;
                return Ok(Some(out));
            }
            apply_json_pointer(current, pointer, payload, op).map(Some)
        }
        LocatorStep::FormField { name } => {
            let s = String::from_utf8_lossy(current);
            let mut pairs: Vec<(String, String)> = s
                .split('&')
                .filter(|part| !part.is_empty())
                .map(|part| match part.split_once('=') {
                    Some((k, v)) => (k.to_string(), v.to_string()),
                    None => (part.to_string(), String::new()),
                })
                .collect();
            let mut found = false;
            let mut out_pairs = Vec::with_capacity(pairs.len() + 1);
            for (k, v) in pairs.drain(..) {
                if !found && k == *name {
                    found = true;
                    match op {
                        InsertionOp::Delete if rest.is_empty() => continue,
                        InsertionOp::Duplicate if rest.is_empty() => {
                            out_pairs.push((k.clone(), v));
                            out_pairs.push((k, String::from_utf8_lossy(payload).into_owned()));
                        }
                        InsertionOp::InjectName if rest.is_empty() => {
                            out_pairs.push((String::from_utf8_lossy(payload).into_owned(), v));
                        }
                        _ => {
                            let updated = transform_nested(v.as_bytes(), rest, payload, op)?;
                            if let Some(new_v) = updated {
                                out_pairs.push((k, String::from_utf8_lossy(&new_v).into_owned()));
                            }
                        }
                    }
                } else {
                    out_pairs.push((k, v));
                }
            }
            if !found && op != InsertionOp::Delete {
                out_pairs.push((name.clone(), String::from_utf8_lossy(payload).into_owned()));
            }
            let joined = out_pairs
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("&");
            Ok(Some(joined.into_bytes()))
        }
        LocatorStep::DelimitedItem { delimiter, index } => {
            let s = String::from_utf8_lossy(current);
            let mut parts: Vec<String> = s.split(delimiter.as_str()).map(ToOwned::to_owned).collect();
            if *index >= parts.len() {
                return Err(EngineError::Insertion(format!(
                    "delimited item index {index} out of bounds (len {})",
                    parts.len()
                )));
            }
            let target_item = parts[*index].clone();
            match op {
                InsertionOp::Delete if rest.is_empty() => {
                    parts.remove(*index);
                }
                InsertionOp::Duplicate if rest.is_empty() => {
                    parts.insert(*index + 1, String::from_utf8_lossy(payload).into_owned());
                }
                _ => {
                    if let Some(new_item) =
                        transform_nested(target_item.as_bytes(), rest, payload, op)?
                    {
                        parts[*index] = String::from_utf8_lossy(&new_item).into_owned();
                    } else {
                        parts.remove(*index);
                    }
                }
            }
            Ok(Some(parts.join(delimiter).into_bytes()))
        }
        LocatorStep::ByteSpan { start, end } => {
            if *start > *end || *end > current.len() {
                return Err(EngineError::Insertion(format!(
                    "byte span {start}..{end} out of bounds (len {})",
                    current.len()
                )));
            }
            let slice = &current[*start..*end];
            let replacement = transform_nested(slice, rest, payload, op)?.unwrap_or_default();
            let mut out = Vec::with_capacity(current.len() - (end - start) + replacement.len());
            out.extend_from_slice(&current[..*start]);
            out.extend_from_slice(&replacement);
            out.extend_from_slice(&current[*end..]);
            Ok(Some(out))
        }
        LocatorStep::Marker { token } => {
            let token_bytes = token.as_bytes();
            let pos = current
                .windows(token_bytes.len())
                .position(|w| w == token_bytes)
                .ok_or_else(|| EngineError::Insertion(format!("marker not found: {token}")))?;
            let replacement = transform_nested(token_bytes, rest, payload, op)?.unwrap_or_default();
            let mut out = Vec::with_capacity(current.len() - token_bytes.len() + replacement.len());
            out.extend_from_slice(&current[..pos]);
            out.extend_from_slice(&replacement);
            out.extend_from_slice(&current[pos + token_bytes.len()..]);
            Ok(Some(out))
        }
        LocatorStep::RegexGroup {
            pattern, group, ..
        } => {
            let re = compiled(pattern)?;
            let text = String::from_utf8_lossy(current);
            let caps = re.captures(&text).ok_or_else(|| {
                EngineError::Insertion(format!("regex did not match: {pattern}"))
            })?;
            let m = caps.get(*group).ok_or_else(|| {
                EngineError::Insertion(format!("regex group {group} not found"))
            })?;
            let replacement =
                transform_nested(m.as_str().as_bytes(), rest, payload, op)?.unwrap_or_default();
            let mut out = Vec::with_capacity(text.len());
            out.extend_from_slice(&text.as_bytes()[..m.start()]);
            out.extend_from_slice(&replacement);
            out.extend_from_slice(&text.as_bytes()[m.end()..]);
            Ok(Some(out))
        }
        other => Err(EngineError::Insertion(format!(
            "unsupported nested locator step: {other:?}"
        ))),
    }
}

/// Compiles a pattern, or takes it from the last few. Compiling takes longer than the rest of a request, and a job
/// uses the same pattern for every payload.
fn compiled(pattern: &str) -> Result<Regex, EngineError> {
    const KEEP: usize = 32;
    thread_local! {
        static LAST: std::cell::RefCell<std::collections::VecDeque<Regex>> = const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
    }
    LAST.with_borrow_mut(|last| {
        if let Some(known) = last.iter().find(|r| r.as_str() == pattern) {
            return Ok(known.clone());
        }
        let re = Regex::new(pattern).map_err(|e| EngineError::Insertion(format!("invalid regex: {e}")))?;
        last.truncate(KEEP - 1);
        last.push_front(re.clone());
        Ok(re)
    })
}

fn apply_json_pointer(
    body: &[u8],
    pointer: &str,
    payload: &[u8],
    op: InsertionOp,
) -> Result<Vec<u8>, EngineError> {
    if let InsertionOp::Json {
        mode: JsonValueMode::RawLiteral,
    } = op
    {
        // Support raw unquoted JSON injection (even intentionally non-RFC/malformed JSON)
        // by locating the field via serde_json first, replacing with a unique sentinel, and
        // splicing the raw bytes in.
        let sentinel = "__HTTP_ENGINE_RAW_JSON_SENTINEL_7F3A9C__";
        let mut doc: JsonValue = serde_json::from_slice(body)
            .map_err(|e| EngineError::Insertion(format!("invalid JSON body: {e}")))?;
        set_json_pointer(
            &mut doc,
            pointer,
            Some(sentinel.as_bytes().to_vec()),
            true,
            InsertionOp::Replace,
        )?;
        let serialized = serde_json::to_string(&doc)
            .map_err(|e| EngineError::Insertion(format!("JSON serialize failed: {e}")))?;
        let quoted_sentinel = format!("\"{sentinel}\"");
        let raw_payload = String::from_utf8_lossy(payload);
        let spliced = serialized.replacen(&quoted_sentinel, &raw_payload, 1);
        return Ok(spliced.into_bytes());
    }

    let mut doc: JsonValue = serde_json::from_slice(body)
        .map_err(|e| EngineError::Insertion(format!("invalid JSON body: {e}")))?;
    let existing = doc.pointer(pointer).cloned();
    let existing_bytes = match &existing {
        Some(JsonValue::String(s)) => s.as_bytes().to_vec(),
        Some(v) => serde_json::to_vec(v).unwrap_or_default(),
        None => Vec::new(),
    };
    let updated = mutate_bytes(&existing_bytes, payload, op);
    let as_string = matches!(
        op,
        InsertionOp::Json {
            mode: JsonValueMode::AsString
        }
    ) || existing.as_ref().map(|v| v.is_string()).unwrap_or(true);
    set_json_pointer(&mut doc, pointer, updated, as_string, op)?;
    serde_json::to_vec(&doc)
        .map_err(|e| EngineError::Insertion(format!("JSON serialize failed: {e}")))
}

fn set_json_pointer(
    doc: &mut JsonValue,
    pointer: &str,
    new_val: Option<Vec<u8>>,
    force_string: bool,
    op: InsertionOp,
) -> Result<(), EngineError> {
    if !pointer.starts_with('/') {
        return Err(EngineError::Insertion(format!(
            "JSON pointer must start with '/': {pointer}"
        )));
    }
    let tokens: Vec<String> = pointer[1..]
        .split('/')
        .map(|t| t.replace("~1", "/").replace("~0", "~"))
        .collect();
    if tokens.is_empty() {
        return Err(EngineError::Insertion("empty JSON pointer".into()));
    }

    let mut cur = doc;
    for tok in &tokens[..tokens.len() - 1] {
        cur = match cur {
            JsonValue::Object(map) => map
                .get_mut(tok)
                .ok_or_else(|| EngineError::Insertion(format!("JSON key not found: {tok}")))?,
            JsonValue::Array(arr) => {
                let idx: usize = tok
                    .parse()
                    .map_err(|_| EngineError::Insertion(format!("invalid array index: {tok}")))?;
                arr.get_mut(idx).ok_or_else(|| {
                    EngineError::Insertion(format!("JSON array index out of bounds: {idx}"))
                })?
            }
            _ => {
                return Err(EngineError::Insertion(format!(
                    "cannot traverse non-container at {tok}"
                )))
            }
        };
    }

    let leaf = &tokens[tokens.len() - 1];
    match cur {
        JsonValue::Object(map) => {
            if matches!(op, InsertionOp::Delete) {
                map.remove(leaf);
            } else if let Some(bytes) = new_val {
                if matches!(op, InsertionOp::InjectName) {
                    let val = map.remove(leaf).unwrap_or(JsonValue::Null);
                    let new_key = String::from_utf8_lossy(&bytes).into_owned();
                    map.insert(new_key, val);
                } else {
                    let val = if force_string {
                        JsonValue::String(String::from_utf8_lossy(&bytes).into_owned())
                    } else {
                        serde_json::from_slice(&bytes).unwrap_or_else(|_| {
                            JsonValue::String(String::from_utf8_lossy(&bytes).into_owned())
                        })
                    };
                    map.insert(leaf.clone(), val);
                }
            } else {
                map.remove(leaf);
            }
            Ok(())
        }
        JsonValue::Array(arr) => {
            let idx: usize = leaf
                .parse()
                .map_err(|_| EngineError::Insertion(format!("invalid array index: {leaf}")))?;
            if idx >= arr.len() {
                return Err(EngineError::Insertion(format!(
                    "JSON array index out of bounds: {idx}"
                )));
            }
            if matches!(op, InsertionOp::Delete) {
                arr.remove(idx);
            } else if let Some(bytes) = new_val {
                let val = if force_string {
                    JsonValue::String(String::from_utf8_lossy(&bytes).into_owned())
                } else {
                    serde_json::from_slice(&bytes).unwrap_or_else(|_| {
                        JsonValue::String(String::from_utf8_lossy(&bytes).into_owned())
                    })
                };
                arr[idx] = val;
            } else {
                arr.remove(idx);
            }
            Ok(())
        }
        _ => Err(EngineError::Insertion(
            "JSON pointer parent is not an object or array".into(),
        )),
    }
}

impl WireRequest {
    /// Apply one or more `(InsertionPoint, payload_bytes)` mutations, returning a new `WireRequest`.
    pub fn apply_insertions(
        &self,
        insertions: &[(&InsertionPoint, &[u8])],
    ) -> Result<Self, EngineError> {
        let mut req = self.clone();
        for (ip, raw_payload) in insertions {
            let encoded = apply_encodings(raw_payload, &ip.encoding);
            req = apply_single_insertion(req, ip, &encoded)?;
        }
        Ok(req)
    }
}

fn apply_single_insertion(
    req: WireRequest,
    ip: &InsertionPoint,
    payload: &[u8],
) -> Result<WireRequest, EngineError> {
    if ip.path.is_empty() {
        return Err(EngineError::Insertion(format!(
            "insertion point '{}' has empty path",
            ip.id
        )));
    }
    let first = &ip.path[0];
    let rest = &ip.path[1..];

    match req {
        WireRequest::RawBytes { bytes } => {
            let updated = transform_nested(&bytes, &ip.path, payload, ip.operation)?
                .unwrap_or_default();
            Ok(WireRequest::RawBytes {
                bytes: Bytes::from(updated),
            })
        }
        WireRequest::RawFrames { .. } => Err(EngineError::Insertion(
            "apply_insertions is not yet supported on RawFrames".into(),
        )),
        WireRequest::Structured {
            method,
            mut target,
            version,
            mut headers,
            mut body,
            fixups,
        } => {
            match first {
                LocatorStep::Marker { token } => {
                    let needle = token.as_bytes();
                    if target.windows(needle.len()).any(|w| w == needle) {
                        let out = transform_nested(&target, &ip.path, payload, ip.operation)?
                            .unwrap_or_default();
                        target = Bytes::from(out);
                    } else if body.windows(needle.len()).any(|w| w == needle) {
                        let out = transform_nested(&body, &ip.path, payload, ip.operation)?
                            .unwrap_or_default();
                        body = Bytes::from(out);
                    } else if let Some(h) = headers
                        .iter_mut()
                        .find(|h| h.value.windows(needle.len()).any(|w| w == needle))
                    {
                        let out = transform_nested(&h.value, &ip.path, payload, ip.operation)?
                            .unwrap_or_default();
                        h.value = Bytes::from(out);
                    } else {
                        return Err(EngineError::Insertion(format!(
                            "marker '{token}' not found in target, headers, or body"
                        )));
                    }
                }
                LocatorStep::PathSegment { name } => {
                    let placeholder = format!("{{{name}}}");
                    let target_str = String::from_utf8_lossy(&target);
                    if target_str.contains(&placeholder) {
                        let replacement =
                            transform_nested(placeholder.as_bytes(), rest, payload, ip.operation)?
                                .unwrap_or_default();
                        let updated =
                            target_str.replacen(&placeholder, &String::from_utf8_lossy(&replacement), 1);
                        target = Bytes::from(updated);
                    } else {
                        return Err(EngineError::Insertion(format!(
                            "path segment placeholder '{{{name}}}' not found in target"
                        )));
                    }
                }
                LocatorStep::QueryParam { name, occurrence } => {
                    let target_str = String::from_utf8_lossy(&target);
                    let (path_part, query_part) = match target_str.split_once('?') {
                        Some((p, q)) => (p, Some(q)),
                        None => (&*target_str, None),
                    };
                    let mut pairs: Vec<(String, String)> = query_part
                        .unwrap_or("")
                        .split('&')
                        .filter(|p| !p.is_empty())
                        .map(|p| match p.split_once('=') {
                            Some((k, v)) => (k.to_string(), v.to_string()),
                            None => (p.to_string(), String::new()),
                        })
                        .collect();
                    let want_occ = occurrence.unwrap_or(0);
                    let mut seen = 0usize;
                    let mut matched = false;
                    let mut new_pairs = Vec::with_capacity(pairs.len() + 1);
                    for (k, v) in pairs.drain(..) {
                        if k == *name {
                            if seen == want_occ {
                                matched = true;
                                match ip.operation {
                                    InsertionOp::Delete if rest.is_empty() => {}
                                    InsertionOp::Duplicate if rest.is_empty() => {
                                        new_pairs.push((k.clone(), v));
                                        new_pairs
                                            .push((k, String::from_utf8_lossy(payload).into_owned()));
                                    }
                                    InsertionOp::InjectName if rest.is_empty() => {
                                        new_pairs.push((
                                            String::from_utf8_lossy(payload).into_owned(),
                                            v,
                                        ));
                                    }
                                    _ => {
                                        if let Some(upd) =
                                            transform_nested(v.as_bytes(), rest, payload, ip.operation)?
                                        {
                                            new_pairs.push((
                                                k,
                                                String::from_utf8_lossy(&upd).into_owned(),
                                            ));
                                        }
                                    }
                                }
                            } else {
                                new_pairs.push((k, v));
                            }
                            seen += 1;
                        } else {
                            new_pairs.push((k, v));
                        }
                    }
                    if !matched && ip.operation != InsertionOp::Delete {
                        new_pairs.push((name.clone(), String::from_utf8_lossy(payload).into_owned()));
                    }
                    let rebuilt = if new_pairs.is_empty() {
                        path_part.to_string()
                    } else {
                        let qs = new_pairs
                            .into_iter()
                            .map(|(k, v)| format!("{k}={v}"))
                            .collect::<Vec<_>>()
                            .join("&");
                        format!("{path_part}?{qs}")
                    };
                    target = Bytes::from(rebuilt);
                }
                LocatorStep::HeaderValue { name, occurrence } => {
                    let want_occ = occurrence.unwrap_or(0);
                    let mut seen = 0usize;
                    let mut matched = false;
                    let mut out_headers = Vec::with_capacity(headers.len() + 1);
                    for h in headers.drain(..) {
                        if h.name_eq_ignore_ascii_case(name) {
                            if seen == want_occ {
                                matched = true;
                                match ip.operation {
                                    InsertionOp::Delete if rest.is_empty() => {}
                                    InsertionOp::Duplicate if rest.is_empty() => {
                                        out_headers.push(h.clone());
                                        out_headers.push(RawHeader::new(
                                            h.name,
                                            Bytes::copy_from_slice(payload),
                                        ));
                                    }
                                    InsertionOp::InjectName if rest.is_empty() => {
                                        out_headers.push(RawHeader::new(
                                            Bytes::copy_from_slice(payload),
                                            h.value,
                                        ));
                                    }
                                    _ => {
                                        if let Some(upd) = transform_nested(
                                            &h.value,
                                            rest,
                                            payload,
                                            ip.operation,
                                        )? {
                                            out_headers.push(RawHeader::new(h.name, Bytes::from(upd)));
                                        }
                                    }
                                }
                            } else {
                                out_headers.push(h);
                            }
                            seen += 1;
                        } else {
                            out_headers.push(h);
                        }
                    }
                    if !matched && ip.operation != InsertionOp::Delete {
                        out_headers.push(RawHeader::new(
                            name.clone(),
                            Bytes::copy_from_slice(payload),
                        ));
                    }
                    headers = out_headers;
                }
                LocatorStep::HeaderName { occurrence } => {
                    let h = headers.get_mut(*occurrence).ok_or_else(|| {
                        EngineError::Insertion(format!("header index {occurrence} out of bounds"))
                    })?;
                    let upd = transform_nested(&h.name, rest, payload, ip.operation)?
                        .unwrap_or_default();
                    h.name = Bytes::from(upd);
                }
                LocatorStep::CookieValue { name } => {
                    let existing_idx = headers
                        .iter()
                        .position(|h| h.name_eq_ignore_ascii_case(b"cookie"));
                    let mut cookies: Vec<(String, String)> = existing_idx
                        .map(|idx| {
                            String::from_utf8_lossy(&headers[idx].value)
                                .split(';')
                                .filter_map(|part| {
                                    let trimmed = part.trim();
                                    if trimmed.is_empty() {
                                        return None;
                                    }
                                    Some(match trimmed.split_once('=') {
                                        Some((k, v)) => (k.trim().to_string(), v.trim().to_string()),
                                        None => (trimmed.to_string(), String::new()),
                                    })
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    let mut matched = false;
                    let mut out_cookies = Vec::with_capacity(cookies.len() + 1);
                    for (k, v) in cookies.drain(..) {
                        if !matched && k == *name {
                            matched = true;
                            match ip.operation {
                                InsertionOp::Delete if rest.is_empty() => {}
                                InsertionOp::Duplicate if rest.is_empty() => {
                                    out_cookies.push((k.clone(), v));
                                    out_cookies
                                        .push((k, String::from_utf8_lossy(payload).into_owned()));
                                }
                                _ => {
                                    if let Some(upd) =
                                        transform_nested(v.as_bytes(), rest, payload, ip.operation)?
                                    {
                                        out_cookies
                                            .push((k, String::from_utf8_lossy(&upd).into_owned()));
                                    }
                                }
                            }
                        } else {
                            out_cookies.push((k, v));
                        }
                    }
                    if !matched && ip.operation != InsertionOp::Delete {
                        out_cookies.push((name.clone(), String::from_utf8_lossy(payload).into_owned()));
                    }
                    let joined = out_cookies
                        .into_iter()
                        .map(|(k, v)| format!("{k}={v}"))
                        .collect::<Vec<_>>()
                        .join("; ");
                    match existing_idx {
                        Some(idx) if joined.is_empty() => {
                            headers.remove(idx);
                        }
                        Some(idx) => headers[idx].value = Bytes::from(joined),
                        None if !joined.is_empty() => {
                            headers.push(RawHeader::new(Bytes::from_static(b"Cookie"), Bytes::from(joined)));
                        }
                        None => {}
                    }
                }
                LocatorStep::JsonPointer { .. }
                | LocatorStep::FormField { .. }
                | LocatorStep::DelimitedItem { .. }
                | LocatorStep::DecodeLayer { .. } => {
                    let out = transform_nested(&body, &ip.path, payload, ip.operation)?
                        .unwrap_or_default();
                    body = Bytes::from(out);
                }
                LocatorStep::ByteSpan { .. } => {
                    let out = transform_nested(&body, &ip.path, payload, ip.operation)?
                        .unwrap_or_default();
                    body = Bytes::from(out);
                }
                LocatorStep::RegexGroup { scope, .. } => match scope {
                    LocatorScope::Target => {
                        let out = transform_nested(&target, &ip.path, payload, ip.operation)?
                            .unwrap_or_default();
                        target = Bytes::from(out);
                    }
                    LocatorScope::Body => {
                        let out = transform_nested(&body, &ip.path, payload, ip.operation)?
                            .unwrap_or_default();
                        body = Bytes::from(out);
                    }
                    LocatorScope::Raw => {
                        return Err(EngineError::Insertion(
                            "LocatorScope::Raw requires WireRequest::RawBytes".into(),
                        ))
                    }
                },
                LocatorStep::GraphQlVariable { name } => {
                    let pointer = format!("/variables/{name}");
                    let mut steps = vec![LocatorStep::JsonPointer { pointer }];
                    steps.extend_from_slice(rest);
                    let out = transform_nested(&body, &steps, payload, ip.operation)?
                        .unwrap_or_default();
                    body = Bytes::from(out);
                }
                LocatorStep::XmlElementPath { path } => {
                    let parts: Vec<&str> = path
                        .split('/')
                        .filter(|s| !s.is_empty())
                        .collect();
                    let body_str = String::from_utf8_lossy(&body);
                    let (inner_s, inner_e) = crate::criteria::find_xml_element_inner_span(&body_str, &parts)
                        .ok_or_else(|| {
                            EngineError::Insertion(format!("XML element path not found: '{path}'"))
                        })?;
                    let replacement = transform_nested(
                        &body_str.as_bytes()[inner_s..inner_e],
                        rest,
                        payload,
                        ip.operation,
                    )?
                    .unwrap_or_default();
                    let mut out = Vec::with_capacity(body_str.len() + replacement.len());
                    out.extend_from_slice(&body_str.as_bytes()[..inner_s]);
                    out.extend_from_slice(&replacement);
                    out.extend_from_slice(&body_str.as_bytes()[inner_e..]);
                    body = Bytes::from(out);
                }
                LocatorStep::GraphQlInlineArg { path } => {
                    // Locate `argName: <value>` inside either raw GraphQL body or JSON `{"query": "..."}`.
                    let arg_name = path.rsplit('.').next().unwrap_or(path);
                    let pat = format!(
                        r#"(?P<prefix>\b{}\s*:\s*)(?P<val>"(?:\\.|[^"\\])*"|[^\s,\)\}}]+)"#,
                        regex::escape(arg_name)
                    );
                    let re = Regex::new(&pat)
                        .map_err(|e| EngineError::Insertion(format!("bad GraphQL arg regex: {e}")))?;

                    let mutate_gql = |query_text: &str| -> Result<String, EngineError> {
                        let caps = re.captures(query_text).ok_or_else(|| {
                            EngineError::Insertion(format!("GraphQL inline arg '{arg_name}' not found"))
                        })?;
                        let val_m = caps.name("val").unwrap();
                        let replacement = transform_nested(
                            val_m.as_str().as_bytes(),
                            rest,
                            payload,
                            ip.operation,
                        )?
                        .unwrap_or_default();
                        let mut out = String::with_capacity(query_text.len() + replacement.len());
                        out.push_str(&query_text[..val_m.start()]);
                        out.push_str(&String::from_utf8_lossy(&replacement));
                        out.push_str(&query_text[val_m.end()..]);
                        Ok(out)
                    };

                    if let Ok(mut doc) = serde_json::from_slice::<JsonValue>(&body) {
                        if let Some(q) = doc.get("query").and_then(|v| v.as_str()).map(str::to_string) {
                            let new_q = mutate_gql(&q)?;
                            doc["query"] = JsonValue::String(new_q);
                            body = Bytes::from(serde_json::to_vec(&doc).map_err(|e| {
                                EngineError::Insertion(format!("JSON serialize failed: {e}"))
                            })?);
                        } else {
                            return Err(EngineError::Insertion(
                                "GraphQL JSON body missing 'query' field".into(),
                            ));
                        }
                    } else {
                        let raw = String::from_utf8_lossy(&body);
                        body = Bytes::from(mutate_gql(&raw)?);
                    }
                }
                LocatorStep::MultipartField { name, part, occurrence } => {
                    let boundary = headers
                        .iter()
                        .find(|h| h.name_eq_ignore_ascii_case(b"content-type"))
                        .and_then(|h| boundary_of(&h.value))
                        .ok_or_else(|| {
                            EngineError::Insertion("the request has no multipart Content-Type with a boundary".into())
                        })?;
                    let plain = rest.is_empty();
                    let copy = plain && ip.operation == InsertionOp::Duplicate;
                    let part = match ip.operation {
                        InsertionOp::InjectName if plain => MultipartTarget::Name,
                        _ => *part,
                    };
                    let change = |old: &[u8]| transform_nested(old, rest, payload, ip.operation);
                    body = change_part(&body, &boundary, name, occurrence.unwrap_or(0), part, copy, &change)?;
                }
            }

            Ok(WireRequest::Structured {
                method,
                target,
                version,
                headers,
                body,
                fixups,
            })
        }
    }
}
