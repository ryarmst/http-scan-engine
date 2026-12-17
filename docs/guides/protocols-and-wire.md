# Protocols & Raw Wire Fidelity

`http-engine` supports **HTTP/1.1**, **HTTP/2**, **HTTP/3 (QUIC)**, and **WebSockets** through one unified `HttpEngine` surface, while preserving raw byte/frame escape hatches for protocol edge cases.

## Choosing a Protocol

Set `ProtocolPreference` either on `Target::with_protocol(...)` or per request on `RequestOptions.protocol`:

| Preference | Behavior |
| :--- | :--- |
| `ProtocolPreference::Auto` | Over HTTPS, offers ALPN `["h2", "http/1.1"]` and uses whichever the server selects. Over HTTP, uses HTTP/1.1. |
| `ProtocolPreference::Http1Only` | Forces HTTP/1.1 (offers ALPN `["http/1.1"]` over TLS). |
| `ProtocolPreference::Http2Only` | Requires ALPN `h2` over TLS (fails if server downgrades to HTTP/1.1). |
| `ProtocolPreference::Http2PriorKnowledge` | Sends HTTP/2 directly over cleartext TCP (`h2c`). |
| `ProtocolPreference::Http3Only` | Dials QUIC + TLS 1.3 with ALPN `h3` and speaks sans-IO RFC 9114 HTTP/3 + RFC 9204 QPACK. |

## Standard vs. Verbatim Wire Fidelity

Every `WireRequest::Structured` carries a `FixupPolicy`:

- **`FixupPolicy::standard()` (default):** Automatically injects `Host` if missing, recalculates `Content-Length`, normalizes CRLF line endings, lowercases HTTP/2 & HTTP/3 header names, and applies `ClientFingerprintProfile::default_header_order` if a browser profile is configured.
- **`FixupPolicy::verbatim()`:** Sends your exact header names, casing, duplicate headers, ordering, and `Content-Length` verbatim without modification—never reordered even if a browser fingerprint profile is attached.

```rust
use engine_core::{FixupPolicy, WireRequest};

// Send intentionally non-RFC header casing and mismatched Content-Length verbatim:
let req = WireRequest::post("/parse-test")
    .with_fixups(FixupPolicy::verbatim())
    .with_header("Host", "target.local")
    .with_header("X-Custom-Case", "First")
    .with_header("X-Custom-Case", "Second")
    .with_header("Content-Length", "999")
    .with_body("abc");
```

### Raw Bytes & Raw Binary Frames

When you need complete wire control beyond structured headers:

- **`WireRequest::raw(bytes)`** sends exact raw bytes on HTTP/1.1 or directly onto a QUIC bidirectional stream.
- **`WireRequest::frames(vec![RawFrame { ... }])`** emits arbitrary HTTP/2 or HTTP/3 frames—including custom/unknown frame types (`0x21`, GREASE frames, custom `HpackEncodingPolicy` such as `LiteralNeverIndexed` or `NoHuffman`).

## Tolerant Parsing & `ParseAnomaly`

`engine-h1`, `engine-h2`, and `engine-h3` never crash on mildly malformed responses. Instead, they parse best-effort and record structured `ParseAnomaly` entries on `WireResponse.anomalies` (and increment `ExchangeMetrics.anomaly_count`), covering:

- Conflicting `Content-Length` + `Transfer-Encoding` headers
- Duplicate differing `Content-Length` values
- Bare `LF` line endings or malformed status lines
- Decompression failures or decompression-bomb caps (`max_decoded_body_bytes`, default 16 MiB)

## Pinned Connections & Escape Hatches

Use `engine.connect(&target, ConnectOptions::default())` when you need a dedicated connection (`Box<dyn PinnedConnection>`):

- **HTTP/1.1 (`H1PinnedConnection`):** Sequential requests, back-to-back pipelining (`send_pipelined`), raw `write_raw`/`flush`/`read_raw`, `set_nodelay`/`set_cork`, and `101 Switching Protocols` handoff (`into_upgraded_stream`).
- **HTTP/2 (`H2PinnedConnection`):** Sequential requests, single-packet multiplexed `send_pipelined`, raw H2 frame emission.
- **HTTP/3 (`H3PinnedConnection`):** Concurrent QUIC streams (`send_pipelined`), raw H3 frames, and RFC 9221 **QUIC DATAGRAMs** (`write_raw` sends a datagram, `read_raw` receives a datagram).

## WebSockets (`engine-ws`)

`engine-ws` consumes `engine-h1`'s `UpgradedStream` after an HTTP `101 Switching Protocols` handshake, automatically reusing all `Target` resolution, SNI overrides, proxies (HTTP CONNECT / SOCKS5), TLS profiles, `ScopeGuardrail`, and nanosecond timing instrumentation.

```rust
use engine_client::{HttpEngine, HttpEngineBuilder};
use engine_core::{ConnectOptions, Target};
use engine_ws::{WsConnectOptions, WsFrame};

let engine = HttpEngineBuilder::new().build()?;
let target = Target::http("127.0.0.1", 8081);
let mut ws = engine
    .connect_ws(&target, "/ws/orders", WsConnectOptions::default(), ConnectOptions::default())
    .await?;

// High-level text message
ws.send_text(r#"{"type":"subscribe","orderId":"ord_1"}"#).await?;

// Low-level raw frame (custom RSV bits, fragmentation, or unmasked test frame)
ws.send_frame(WsFrame::raw(false, 0x04, 0x01, true, b"partial-fragment".as_slice().into())).await?;

// Synchronized multi-frame burst (single contiguous socket write with optional TCP_CORK)
ws.send_burst(&[WsFrame::text("a"), WsFrame::text("b")], true).await?;
```
