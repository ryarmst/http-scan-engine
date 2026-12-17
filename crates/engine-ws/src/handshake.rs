//! RFC 6455 HTTP `101 Switching Protocols` WebSocket handshake helpers (including dependency-free SHA-1).

use base64::Engine as _;
use engine_core::{EngineError, WireRequest, WireResponse};
use rand::RngCore;
use serde::{Deserialize, Serialize};

/// RFC 6455 Section 1.3 WebSocket GUID.
pub const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

/// Options controlling the HTTP/1.1 `101` WebSocket upgrade handshake and session behavior.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WsConnectOptions {
    /// Additional HTTP headers to include on the upgrade request (e.g., `Cookie`, `Authorization`).
    #[serde(default)]
    pub extra_headers: Vec<(String, String)>,
    /// Requested `Sec-WebSocket-Protocol` subprotocols (e.g. `graphql-transport-ws`).
    #[serde(default)]
    pub subprotocols: Vec<String>,
    /// Requested `Sec-WebSocket-Extensions`.
    #[serde(default)]
    pub extensions: Vec<String>,
    /// Explicit `Origin` header value.
    #[serde(default)]
    pub origin: Option<String>,
    /// Deterministic override for `Sec-WebSocket-Key` (16 random Base64 bytes generated if `None`).
    #[serde(default)]
    pub sec_websocket_key: Option<String>,
    /// Validate server `Sec-WebSocket-Accept` hash (set `false` to test malformed handshakes).
    #[serde(default = "default_true")]
    pub validate_accept_key: bool,
    /// Hard per-frame payload byte cap (default 16 MiB).
    #[serde(default = "default_max_frame_bytes")]
    pub max_frame_bytes: usize,
    /// Automatically reply with `PONG` when receiving a `PING` inside `recv_frame` / `recv_message`.
    #[serde(default)]
    pub auto_pong: bool,
}

fn default_true() -> bool {
    true
}

fn default_max_frame_bytes() -> usize {
    16 * 1024 * 1024
}

impl Default for WsConnectOptions {
    fn default() -> Self {
        Self {
            extra_headers: Vec::new(),
            subprotocols: Vec::new(),
            extensions: Vec::new(),
            origin: None,
            sec_websocket_key: None,
            validate_accept_key: true,
            max_frame_bytes: default_max_frame_bytes(),
            auto_pong: false,
        }
    }
}

/// Summary of the completed HTTP `101 Switching Protocols` WebSocket handshake.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WsHandshakeInfo {
    pub status_code: u16,
    pub accept_key: Option<String>,
    pub negotiated_subprotocol: Option<String>,
    pub negotiated_extensions: Option<String>,
    pub response: WireResponse,
}

/// Generate a random 16-byte Base64 `Sec-WebSocket-Key`.
pub fn generate_sec_ws_key() -> String {
    let mut raw = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut raw);
    base64::engine::general_purpose::STANDARD.encode(raw)
}

/// Compute RFC 6455 `Sec-WebSocket-Accept = Base64(SHA-1(key || WS_GUID))`.
pub fn compute_accept_key(sec_ws_key: &str) -> String {
    let mut input = Vec::with_capacity(sec_ws_key.len() + WS_GUID.len());
    input.extend_from_slice(sec_ws_key.trim().as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let digest = sha1(&input);
    base64::engine::general_purpose::STANDARD.encode(digest)
}

/// Build an RFC 6455 HTTP/1.1 WebSocket upgrade `WireRequest`, returning `(request, sec_ws_key)`.
pub fn build_upgrade_request(path: &str, opts: &WsConnectOptions) -> (WireRequest, String) {
    let key = opts
        .sec_websocket_key
        .clone()
        .unwrap_or_else(generate_sec_ws_key);

    let req_path = if path.is_empty() { "/" } else { path };
    let mut req = WireRequest::get(req_path.to_string())
        .with_header("Upgrade", "websocket")
        .with_header("Connection", "Upgrade")
        .with_header("Sec-WebSocket-Key", key.clone())
        .with_header("Sec-WebSocket-Version", "13");

    if let Some(origin) = &opts.origin {
        req = req.with_header("Origin", origin.clone());
    }
    if !opts.subprotocols.is_empty() {
        req = req.with_header("Sec-WebSocket-Protocol", opts.subprotocols.join(", "));
    }
    if !opts.extensions.is_empty() {
        req = req.with_header("Sec-WebSocket-Extensions", opts.extensions.join(", "));
    }
    for (name, val) in &opts.extra_headers {
        req = req.with_header(name.clone(), val.clone());
    }

    (req, key)
}

/// Validate the server's `101 Switching Protocols` upgrade response.
pub fn validate_upgrade_response(
    resp: WireResponse,
    expected_key: &str,
    validate_accept: bool,
) -> Result<WsHandshakeInfo, EngineError> {
    let status = resp.status_code.unwrap_or(0);
    if status != 101 {
        return Err(EngineError::Parse(format!(
            "WebSocket upgrade rejected with HTTP status {status}"
        )));
    }

    let accept_key = resp
        .headers
        .iter()
        .find(|h| h.name_eq_ignore_ascii_case(b"sec-websocket-accept"))
        .map(|h| h.value_str_lossy().trim().to_string());

    if validate_accept {
        let expected_accept = compute_accept_key(expected_key);
        match accept_key.as_deref() {
            Some(actual) if actual == expected_accept => {}
            other => {
                return Err(EngineError::Parse(format!(
                    "WebSocket Sec-WebSocket-Accept mismatch: expected '{expected_accept}', got {other:?}"
                )));
            }
        }
    }

    let negotiated_subprotocol = resp
        .headers
        .iter()
        .find(|h| h.name_eq_ignore_ascii_case(b"sec-websocket-protocol"))
        .map(|h| h.value_str_lossy().trim().to_string());
    let negotiated_extensions = resp
        .headers
        .iter()
        .find(|h| h.name_eq_ignore_ascii_case(b"sec-websocket-extensions"))
        .map(|h| h.value_str_lossy().trim().to_string());

    Ok(WsHandshakeInfo {
        status_code: status,
        accept_key,
        negotiated_subprotocol,
        negotiated_extensions,
        response: resp,
    })
}

/// Pure-Rust FIPS 180-4 SHA-1 implementation (used exclusively for RFC 6455 `Sec-WebSocket-Accept`).
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for block in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (i, &[b0, b1, b2, b3]) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes([b0, b1, b2, b3]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}
