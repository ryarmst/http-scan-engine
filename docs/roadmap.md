# Implementation Roadmap

This roadmap builds `http-engine` incrementally in verifiable milestones. Every milestone includes a deterministic local test suite (loopback servers, raw TCP inspection servers, and timing harnesses) so protocol behavior and timing precision are verified without external targets.

## Status Summary

| Milestone | Scope | Status |
| :--- | :--- | :--- |
| **Milestone 1** | Foundation, transport, raw HTTP/1.1, last-byte sync | Complete |
| **Milestone 2** | Unified sans-IO HTTP/2, HPACK, `Http2Profile`, single-packet release | Complete |
| **Milestone 3** | Scan IR v1, `FlowSpec`, `SessionSlot`s, safe-scan monitor, SQLite/HAR sinks | Complete |
| **Milestone 4** | Sandboxed Luau scripting (`engine-script`) & JSON-RPC/WS daemon (`engine-server`) | Complete |
| **Milestone 5** | Browser TLS fingerprinting (`RustlsConnector` + `tls-boring`) & sans-IO HTTP/3 (`engine-h3`) | Complete |
| **Milestone 6** | Sans-IO RFC 6455 WebSocket engine (`engine-ws`), client & daemon WS sessions | Complete |

---

## Milestone 1: Foundation, Transport & Raw HTTP/1.1 (`engine-core`, `engine-transport`, `engine-h1`, `engine-client` v0.1)

**Goal:** End-to-end HTTP/1.1 engine capable of standard requests, raw/non-RFC requests, pinned connections, nanosecond timing metrics, and HTTP/1.1 last-byte sync.

- **Workspace & Core (`engine-core`):**
  - Initialize Cargo workspace and stub crates (`engine-h3`, `engine-ws`, `engine-script`).
  - Implement `Target`, `WireRequest` (structured + `RawBytes` + immutable builders + `FixupPolicy`), `WireResponse`, `ParseAnomaly`, chained `InsertionPoint` + `InsertionOp` (with core HTTP + JSON + Base64/URL codecs; XML/GraphQL locators follow in M3), `DerivedField` pipeline, `SafetyClass`, typed `Attribution`, `ExchangeRecord`, `ExchangeMetrics`, `TimingReport`, and `RetentionPolicy` (including `max_decoded_body_bytes` decompression-bomb cap).
  - Streaming metrics calculator (SHA-256, SimHash, line/word/byte counters, header-names hash, JSON/HTML structural hash).
- **Transport (`engine-transport`):**
  - `socket2`-backed TCP connector with `TCP_NODELAY`, `TCP_CORK` (Linux), bind address, timeouts, and DNS override / IP pinning.
  - `InstrumentedStream` capturing exact monotonic nanosecond timestamps (`write_started`, `last_byte_sent`, `first_byte_received`).
  - `TlsConnector` trait + `RustlsConnector` implementation (SNI override, custom ALPN, mTLS, insecure dev toggle, TLS metadata capture).
  - HTTP CONNECT & SOCKS5 proxy support.
- **HTTP/1.1 Codec (`engine-h1`):**
  - Sans-IO raw serializer (respecting `FixupPolicy::standard()` vs. `FixupPolicy::verbatim()`).
  - Tolerant response parser (`httparse` + custom `Content-Length`, `Transfer-Encoding: chunked`, close-delimited, and `HEAD`/204/304 framing; records `ParseAnomaly` rather than crashing).
  - `101 Switching Protocols` upgrade handoff returning `UpgradedStream`.
- **Client & Last-Byte Sync (`engine-client`):**
  - Connection pool + `PinnedConnection` (including pipelining and raw `write_raw`/`flush`/`read_raw`).
  - `RequestBatch` supporting `SyncStrategy::Concurrent`, `SyncStrategy::Http1LastByteSync`, and `SyncStrategy::Paced`.
- **Verification:**
  - Loopback raw-TCP capture server verifying exact byte-for-byte preservation of non-RFC headers, ordering, casing, and malformed request lines.
  - Local timing harness verifying `Http1LastByteSync` stages prefix bytes across 20 connections and releases final bytes within tight spread.

---

## Milestone 2: Unified Sans-IO HTTP/2 Engine (`engine-h2`)

**Goal:** Full HTTP/2 client engine with raw framing control, custom HPACK encoding, `Http2Profile` fingerprinting, and sub-millisecond single-packet release.

- **Sans-IO Frame & HPACK Layer (`engine-h2`):**
  - Complete 9-byte frame encoder/decoder (`DATA`, `HEADERS`, `PRIORITY`, `RST_STREAM`, `SETTINGS`, `PING`, `GOAWAY`, `WINDOW_UPDATE`, `CONTINUATION`, and arbitrary raw/unknown frame types).
  - Low-level HPACK integration operating on raw `Vec<(Bytes, Bytes)>` with configurable indexing/Huffman/literal policies.
  - Connection & stream state machine (flow-control windows, concurrent stream multiplexing, `GOAWAY` graceful draining, `h2c` prior knowledge).
  - `Http2Profile` (custom initial `SETTINGS` order/values, `WINDOW_UPDATE`, pseudo-header order) for browser fingerprint alignment.
- **Single-Packet Gate (`SyncStrategy::Http2SinglePacket`):**
  - Stage `K` streams on one H2 connection withholding final closing frames (`END_STREAM` / final 1-byte `DATA` frame or `HEADERS` fragment).
  - Warmup `PING` + single contiguous `BytesMut` write (with optional `TCP_CORK` on Linux) on `gate.release()`.
- **Verification:**
  - Local loopback HTTP/2 server inspecting exact wire frames, verifying `RawFrames` emission, verifying `Http2Profile` `SETTINGS` frame order, and asserting single-TCP-segment arrival for `Http2SinglePacket` batches.

---

## Milestone 3: Job Runner, Multi-Step Flows, Safe-Scan Monitor & Pluggable Sinks (`engine-client` v0.2)

**Goal:** Production-ready scan job & stateful flow execution with real-time health monitoring and scalable storage.

- **Job, SessionSlot & Flow Runner:**
  - Versioned Scan IR (`scan-ir/v1` JSON Schema) for `ScanJobSpec`: `Requests`, `Templated`, `MultiTemplated` (lazy multi-endpoint × multi-slot iteration), `Batched` (with per-round `setup`/`teardown`), and `Flow` (`FlowSpec`: ordered steps, per-step `SessionSlot`, extractors, transforms, `$slot`/`$job`/`$run`/`$steps` vars, conditional `goto`/`retry`/`pause_slot`, mixed single/pinned/gated steps, and guaranteed `teardown`).
  - Named `SessionSlot` manager: arbitrary placements, per-slot `CookieJar`, optional `SlotOwned` connection affinity (NTLM-ready), proactive TTL refresh, single-flight `verify_session` check before pausing a slot, and hold/re-queue of triggering + concurrent failed requests.
  - Deterministic Per-Request Materialization Pipeline (`SessionSlot` → chained `InsertionPoint`s including XML/GraphQL locators → `DerivedField`s → `FixupPolicy` → Scope/Safety → Send) + first-class `BaselinePolicy` control requests.
  - Unified WASMS `Criterion` evaluator (`simple`, `regex`, `jsonpath`, `xpath`) validated against shared cross-language test vectors.
  - `ScanContext` + `ScanProgram` trait for native Rust programmatic scans (including Turbo Intruder-style `queue` + `open_gate`).
  - Engine-wide keyed `RateBudget` manager (Host / SessionSlot / Global) + token-bucket RPS limiter + dynamic concurrency semaphore + `JobHandle` (`pause`, `resume`, `update_rate`, `update_session_slot`, `cancel`).
- **Safe-Scan Health Monitor:**
  - Per-`baseline_key` calibration & rolling window percentiles (`p50`/`p95` TTFB drift) respecting `expected_delay` / `exclude_from_drift`, error/5xx/429 spikes, `Retry-After` handling, hard `scope_allowlist` + `scope_excludes` (including every redirect hop), and `SafetyClass` ceiling enforcement.
- **Sinks (`ExchangeSink`) & Persistence:**
  - `ChannelSink`, `SqliteSink` (WAL mode, indexed metrics + typed `Attribution` columns + compressed/capped blobs + **job checkpoint metadata** for daemon restart resumption), `JsonlSink`, `HarSink` (WASMS-compatible canonical HAR 1.2 + `sha256` hashing validated against shared `@wasms/core` vectors + optional raw-wire/gate-timing attachment), and `FanoutSink`.
- **Verification:**
  - Local stateful test server verifying multi-actor `SessionSlot` isolation, `verify_session` preventing false pauses on expected `403` denials, post-insertion HMAC signing via `DerivedField`, CSRF fetch → extract → transform → conditional retry → H2 gate → `teardown`, and decompression-bomb capping.
  - Local fault-injection server simulating per-endpoint latency degradation (plus an exempt 5s delay check), `429 Retry-After`, and `401 token_expired` to verify throttling, single-slot pausing, `update_session_slot` re-queueing, and clean resumption.
  - Benchmark test running 50k local exchanges through `SqliteSink` verifying bounded RSS memory.

---

## Milestone 4: Thin Control-Plane Daemon & Embedded Scripting (`engine-server`, `engine-script`)

**Goal:** Real-time controllable daemon ready for a Caido-like Web UI and WASMS Orchestrator, plus Turbo Intruder-style inline scripting.

- **Server (`engine-server`, `axum` / `tokio`):**
  - Loopback-bound HTTP/JSON-RPC 2.0 endpoint (`POST /rpc`) with bearer token auth and CORS config.
  - Bidirectional WebSocket endpoint (`GET /ws`) for subscriptions (`telemetry`, `lifecycle`, `safety`, `exchanges` with `metrics_only` / `matched_full` / `full` modes) and instant commands.
  - Interactive managed sessions (`sessions.open` / `sessions.send` / `sessions.batch` / `sessions.close`) for external programmatic drivers (Python/TS/agents).
  - SQLite-backed `results.query`, `results.getExchange`, `results.summary`, and `results.exportHar`.
- **Embedded Script Runtime (`engine-script`):**
  - `ScriptRuntime` trait + sandboxed **Luau (`mlua`)** runtime (memory/CPU limits, zero raw FS/net access) bridging `ScanContext`, `http.*` builders, `extract.*`, and `crypto.*` helpers for `WorkloadSpec::Script`.
- **Verification:**
  - Integration tests driving a full scan lifecycle over HTTP + WebSocket (create job → stream telemetry → trigger latency-drift pause → receive `safety_alert` → hot-update rate → resume → query paginated metrics → export HAR 1.2).
  - Sandboxed script tests verifying multi-step extraction + gate release and verifying script memory/timeout limits and scope enforcement.

---

## Milestone 5: Browser TLS Emulation & HTTP/3 (`tls-boring`, `engine-h3`)

**Goal:** Fill in the pluggable TLS impersonation and HTTP/3 seams without changing upstream APIs.

- **Browser TLS Impersonation:**
  - Feature-gated `BoringTlsConnector` (`tls-boring`) implementing `TlsConnector` with built-in `ClientFingerprintProfile` presets (`Chrome`, `Firefox`, `Safari`) combining TLS ClientHello + `Http2Profile` + default header ordering.
- **HTTP/3 (`engine-h3`):**
  - Implement QUIC + HTTP/3 backend (`quiche` or `quinn` + custom H3/QPACK framing) behind `Protocol::Http3` and `SyncStrategy::Http3Burst`.

---

## Milestone 6: WebSocket Engine (`engine-ws`)

**Goal:** Extend the engine to support stateful WebSocket testing (aligned with WASMS `protocol: "websocket"`).

- Consume `engine-h1`'s `UpgradedStream` to establish WebSocket sessions reusing all `Target`, proxy, `TlsProfile`, timing, and `ExchangeSink` plumbing.
- Support raw/malformed WebSocket frames (fragmentation, opcodes, masking, RSV bits), synchronized multi-frame bursts, and bidirectional message streaming over the control plane.
