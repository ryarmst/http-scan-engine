# Architecture

This document defines the internal architecture, crate boundaries, protocol stack decisions, and extensibility seams for `http-engine`.

---

## 1. Design Principles

1. **Simple by default, raw when needed (Montoya-inspired ergonomics, `rawhttp` fidelity).**
   Callers should be able to fire a standard HTTP request or a templated fuzz job in a few lines with safe defaults, yet drop down to exact wire bytes, custom HTTP/2 frame sequences, or manual socket flushing without switching libraries.
2. **Non-lossy wire representation.**
   Standard Rust `http::Request` / `http::HeaderMap` / `http::Uri` types enforce strict RFC validation and normalize casing, whitespace, and ordering. Our core layer stores exact bytes (`Bytes`) and ordered header lists (`Vec<RawHeader>`), offering opt-in conversions to/from `http` crate types only at the edges.
3. **Sans-IO protocol codecs.**
   Protocol framing and parsing (HTTP/1.1, HTTP/2, and future HTTP/3) are implemented as pure state machines operating on byte buffers (`BytesMut` / `Bytes`), completely decoupled from Tokio I/O. This yields:
   - Deterministic unit testing without sockets.
   - Exact control over buffer boundaries and flush points (essential for last-byte sync and H2 single-packet release).
   - Shared machinery for compliant requests, browser fingerprint emulation, and non-RFC testing.
4. **Execution separated from deep analysis.**
   The engine computes fast, constant-memory **per-exchange metrics** (split timings, sizes, structural hashes, parse anomalies) and evaluates lightweight **inline triggers** (safe-scan health monitor, WAF/rate-limit/auth-expiry matchers). Heavyweight response clustering, cross-request anomaly detection, and vulnerability classification live outside the engine, consuming the `ExchangeSink` stream or store.
5. **Library first, daemon second.**
   All core capabilities live in embeddable Rust library crates (`engine-client` and below). `engine-server` is a thin transport adapter exposing the exact same job runner, event bus, and control handle over HTTP/JSON-RPC and WebSockets.

---

## 2. Layered System Architecture

```text
┌────────────────────────────────────────────────────────────────────────────┐
│  engine-server (Thin Daemon)                                               │
│  HTTP / JSON-RPC (Commands, Queries, Export)  │  WebSocket (Live Control   │
│                                               │  & Telemetry/Result Stream)│
└───────────────────────────────────────┬────────────────────────────────────┘
                                        │ Calls Rust API directly
┌───────────────────────────────────────▼────────────────────────────────────┐
│  engine-client (Orchestration & Runtime Layer)                             │
│  ┌────────────────┐ ┌────────────────────┐ ┌────────────────────────────┐  │
│  │ Job & Flow     │ │ Gate / Batch       │ │ Safe-Scan Health Monitor   │  │
│  │ Runner         │ │ Scheduler          │ │ (Per-endpoint drift, 429,  │  │
│  │ (MultiTemplate,│ │ (Last-Byte Sync,   │ │  scope allow/exclude,      │  │
│  │  FlowSpec,     │ │  H2 Single-Packet) │ │  SafetyClass ceiling)      │  │
│  │  SessionSlots) │ └─────────┬──────────┘ └─────────────┬──────────────┘  │
│  └───────┬────────┘           │                          │                 │
│          │   ▲                │   ┌──────────────────────┴──────────────┐  │
│          │   └─ engine-script │   │ Engine-Wide Keyed RateBudget Mgr    │  │
│  ┌───────▼────────────────────▼───▼──────────────────────┬──────────────┐  │
│  │ Connection Manager & SessionSlot Pool (Affinity/NTLM) │              │  │
│  └───────┬───────────────────────────────────────────────▼──────────────┘  │
│          │                                               ▼                 │
│          │                                     ┌────────────────────────┐  │
│          │                                     │ ExchangeSink Fan-out   │  │
│          │                                     │ (WS Stream, SQLite,    │  │
│          │                                     │  JSONL, HAR 1.2)       │  │
└──────────┼─────────────────────────────────────┴────────────────────────┘  │
           │
┌──────────▼─────────────────────────────────────────────────────────────────┐
│  Protocol Codecs (Sans-IO)                                                 │
│  ┌─────────────────┐ ┌──────────────────────┐ ┌──────────────┐ ┌────────┐  │
│  │ engine-h1       │ │ engine-h2            │ │ engine-h3    │ │ engine │  │
│  │ Raw serializer, │ │ Unified raw frame +  │ │ (Placeholder │ │ -ws    │  │
│  │ httparse +      │ │ HPACK codec, H2      │ │  traits for  │ │ (Future│  │
│  │ tolerant reader │ │ fingerprint profiles │ │  QUIC/H3)    │ │  WS)   │  │
│  └────────┬────────┘ └──────────┬───────────┘ └──────┬───────┘ └───┬────┘  │
└───────────┼─────────────────────┼────────────────────┼─────────────┼───────┘
            └─────────────────────▼────────────────────▼─────────────┘
┌────────────────────────────────────────────────────────────────────────────┐
│  engine-transport (Network & TLS Layer)                                    │
│  • socket2 TCP/UDP tuning (TCP_NODELAY, TCP_CORK, SO_SNDBUF, bind IP)      │
│  • Custom DNS Resolver & per-target IP pinning                             │
│  • Proxy Tunneling (HTTP CONNECT, SOCKS5, upstream proxy chains)           │
│  • Pluggable TlsConnector (rustls default; BoringSSL/impersonate ready)    │
│  • InstrumentedStream wrapper (nanosecond first/last byte timestamps)      │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Protocol Decisions

### 3.1 HTTP/1.1 (`engine-h1`)
- **Serializer:** Custom byte-level serializer operating on `WireRequest`. Respects exact header ordering, casing, whitespace, duplicate headers, custom request-target syntax, and explicit `FixupPolicy` (whether to compute `Content-Length`, inject `Host`, or normalize CRLF).
- **Parser:** Uses `httparse` for lenient status-line/header parsing paired with a custom body reader supporting `Content-Length`, `Transfer-Encoding: chunked`, close-delimited bodies, `HEAD`/204/304 rules, and graceful handling of non-RFC responses (recording `ParseAnomaly` items instead of aborting).
- **Last-Byte Sync:** Splits wire serialization into `(prefix, tail)` (default `tail = 1` byte). Stages `prefix` across `N` warmed connections, awaits an async barrier, optionally toggles `TCP_NODELAY` / `TCP_CORK`, and flushes all `tail` buffers simultaneously.
- **Upgrade Handoff:** When a `101 Switching Protocols` response is observed (e.g., WebSocket or `h2c`), `engine-h1` can yield the underlying `InstrumentedStream` + any unparsed read-ahead bytes cleanly to `engine-ws` or `engine-h2`.

### 3.2 HTTP/2 (`engine-h2`) — Unified Sans-IO Engine
We build a **single unified sans-IO HTTP/2 engine** rather than splitting standard traffic (`h2` crate) and raw traffic across two engines:
- **Framing Layer:** Explicit encoder/decoder for the 9-byte frame header and all RFC 9113 frame types (`DATA`, `HEADERS`, `PRIORITY`, `RST_STREAM`, `SETTINGS`, `PUSH_PROMISE`, `PING`, `GOAWAY`, `WINDOW_UPDATE`, `CONTINUATION`) plus arbitrary unknown/reserved frame types.
- **HPACK Layer:** Built on a low-level HPACK codec (`hpack_codec` / `fluke-hpack` or thin custom encoder) operating on raw `Vec<(Bytes, Bytes)>` so callers can choose literal vs. indexed vs. Huffman encoding and emit non-RFC pseudo-headers or header names when explicitly requested.
- **Browser HTTP/2 Fingerprinting (Akamai / JA4H-style):** Because we control connection setup directly, an `Http2Profile` specifies exact initial `SETTINGS` parameter order & values, initial connection `WINDOW_UPDATE` increment, pseudo-header order (`:method`, `:authority`, `:scheme`, `:path`), `PRIORITY` frame tree, and `HEADERS` flag layout.
- **Single-Packet Release:** Stages `K` streams on one active TCP/TLS connection, sending headers + body while withholding the closing fragment (either a 1-byte final `DATA` frame with `END_STREAM` or final `HEADERS` fragment). On `gate.release()`, all `K` closing frames are encoded into a single contiguous `BytesMut` buffer and written in one `write_all` call (optionally bracketed by `TCP_CORK` on Linux and preceded by a warmup `PING` to prime TCP `cwnd`).

### 3.3 HTTP/3 (`engine-h3`) — Placeholders for Future Phase
To ensure HTTP/3 slots in cleanly later without breaking callers:
- `Protocol::Http3` and `ProtocolPreference::Http3Only` / `Auto` exist in `engine-core` from day one.
- `SyncStrategy::Http3Burst` exists in the batch/gate enum (returning `EngineError::UnsupportedProtocol("http/3 not yet implemented")` until Milestone 5).
- `engine-h3` defines the `QuicTransport` and `H3Connection` trait stubs so either **Cloudflare `quiche`** (sans-IO, best for UDP datagram coalescing and custom framing) or **`quinn` + custom H3 framing** (pure Rust) can be plugged in behind the same `Connection` abstraction.

### 3.4 WebSockets (`engine-ws`) — Placeholders for Future Phase
- `engine-transport` exposes `TransportStream` (which hides TCP vs. TLS vs. proxied streams).
- `engine-h1` supports returning an upgraded `UpgradedStream { stream, leftover_bytes, response }`.
- `engine-ws` starts as a stub crate defining `WsMessage`, `WsFrame`, and `WsSession` traits so future WebSocket scanning (matching WASMS `protocol: "websocket"`) reuses the same `Target`, `TlsProfile`, `ProxyConfig`, `TimingReport`, and `ExchangeSink`.

---

## 4. TLS & Browser Impersonation Architecture

WASMS `Controls` track `requiredClientTraits`: `tls-fingerprint`, `http2-fingerprint`, and `header-order`. To support bot-detection compatibility in the future without blocking Milestone 1:

```rust
#[async_trait]
pub trait TlsConnector: Send + Sync {
    async fn connect(
        &self,
        stream: Box<dyn AsyncTransport>,
        sni: &str,
        alpn: &[Vec<u8>],
        profile: &TlsProfile,
    ) -> Result<TlsConnection, TransportError>;
}
```

- **Milestone 1 Backend (`RustlsConnector`):** Pure Rust, fast, zero C dependencies. Supports SNI override, custom ALPN negotiation, mTLS client certs, optional insecure cert bypass (for staging/self-signed targets), and TLS metadata capture (negotiated version, cipher suite, ALPN, peer cert chain hashes).
- **Future Impersonation Backend (`BoringTlsConnector`, behind Cargo feature `tls-boring`):** Uses BoringSSL (`boring` crate) to honor full `TlsProfile` specifications:
  - TLS version range (including legacy TLS 1.0/1.1 if needed for older targets)
  - Exact cipher suite list & GREASE values
  - Extension ordering, elliptic curves / key shares, signature algorithms, ALPS, cert compression (Brotli/zlib)
  - Composed with `Http2Profile` and default header ordering inside a single high-level **`ClientFingerprintProfile`** (e.g., `Chrome131`, `Firefox133`, `Safari18`, or `Custom(...)`).

---

## 5. Execution vs. Analysis Boundary

| Responsibility | Owner | Rationale |
| :--- | :--- | :--- |
| Wire serialization, framing, TLS, TCP tuning, gates | **`http-engine`** | Core transport & protocol fidelity. |
| Ordered multi-step flows (`FlowSpec`), extractors/transforms, sandboxed `ScanContext` scripts | **`http-engine`** (`engine-client` + optional `engine-script`) | Stateful steps (CSRF/nonce chaining, setup→gate→teardown, adaptive logic) require tight wire-level control and must pass through the inline Health Monitor and Sink. |
| Per-exchange metrics (split timings, sizes, line/word counts, body SHA-256 + normalized structural hash, anomalies) | **`http-engine`** | Cheap ($O(\text{bytes})$ streaming), needed immediately for UI tables, sorting, filtering, and health monitoring. |
| Inline safety rules (latency drift, 5xx/429 spikes, `blockSignature`, auth-expiry matchers) | **`http-engine`** | Must react in milliseconds *during* dispatch to throttle or pause before harming a target or wasting requests. |
| Optional lightweight include/exclude matchers (e.g., flag or pin exchanges matching regex/status) | **`http-engine`** | Keeps storage bounded and highlights immediate hits in real time. |
| Baseline clustering, multi-request response diffing, statistical anomaly scoring, finding correlation | **External Analyzer / Orchestrator** | Needs full scan context, WASMS `Observation` baselines, and domain logic that evolve independently of HTTP transport. |
| WASMS model reads/writes, test-case selection, credential secrets, TypeScript WASMS → Scan IR (`scan-ir/v1`) compiler | **Orchestrator & WASMS Tooling** | Honors WASMS ADR 0019; engine executes versioned Scan IR (`ScanJobSpec`) with generic `SessionSlot`s, `DerivedField`s, `Criterion`s, and typed `Attribution` without parsing WASMS graphs or storing user credentials. |
