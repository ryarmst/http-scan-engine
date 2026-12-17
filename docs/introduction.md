# Introduction

`http-engine` is a modular Rust execution engine built for **high-precision HTTP/1.1, HTTP/2, HTTP/3 (QUIC), and WebSocket testing**. Unlike general-purpose HTTP clients that normalize headers, hide framing details, or reject malformed responses, `http-engine` gives you ergonomic defaults when you want speed and full byte-level control when you need wire fidelity.

## Why `http-engine` Exists

Security testing, protocol research, and timing analysis often require capabilities that standard HTTP libraries deliberately forbid:

- Preserving exact header casing, duplicate headers, non-RFC characters, or mismatched `Content-Length` / `Transfer-Encoding` framing.
- Staging dozens of requests across HTTP/1.1 sockets, HTTP/2 streams, HTTP/3 QUIC streams, or WebSocket frames and releasing them within sub-millisecond spreads.
- Aligning TLS ClientHello fingerprints, HTTP/2 `SETTINGS` / pseudo-header order, HTTP/3 GREASE settings, and HTTP header order to match real browsers.
- Running multi-step stateful flows and sandboxed scripts safely behind a hard scope guardrail, per-endpoint latency-drift circuit breaker, and keyed rate budgets.
- Exporting every exchange with nanosecond split timings, content/structure hashes, and WASMS-compatible canonical HAR 1.2 + WAL-mode SQLite persistence.

## Separation of Concerns (WASMS ADR 0019)

`http-engine` intentionally separates **execution** from **orchestration** and **analysis**:

| Component | Responsibility |
| :--- | :--- |
| **`http-engine`** (this repo) | Wire execution, timing gates, TLS/protocol fingerprinting, stateful flow/script execution, safe-scan guardrails, and raw metrics/evidence persistence. |
| **Orchestrator / Web UI** | Compiles application surface models (e.g., WASMS) and test cases into versioned `ScanJobSpec`s (`scan-ir/v1`), monitors live telemetry over WebSockets, and manages auth handoffs. |
| **Analyzer** | Queries SQLite/HAR/streamed exchange records, clusters baselines, detects anomalies, and produces findings. |

## Feature Status

| Area | Crate | Status |
| :--- | :--- | :--- |
| Core wire types, chained insertion points, derived fields, WASMS criteria, streaming metrics | `engine-core` | Implemented |
| `socket2` TCP, DNS override, HTTP CONNECT & SOCKS5 proxies, `RustlsConnector`, opt-in `BoringTlsConnector` | `engine-transport` | Implemented |
| Sans-IO HTTP/1.1 serializer, tolerant parser, pipelining, `101` upgrade handoff, last-byte sync | `engine-h1` | Implemented |
| Sans-IO HTTP/2 frame + HPACK/Huffman codec, `Http2Profile`, `h2c`, single-packet release | `engine-h2` | Implemented |
| Pure-Rust QUIC (`quinn`) + sans-IO HTTP/3 + QPACK, `Http3Profile`, coalesced burst, QUIC DATAGRAMs | `engine-h3` | Implemented |
| Sans-IO RFC 6455 WebSocket engine over `UpgradedStream`, raw frames, multi-frame bursts | `engine-ws` | Implemented |
| Pool, pinned connections, Gates, `FlowSpec`, `SessionSlot`s, `HealthMonitor`, SQLite/HAR/JSONL sinks | `engine-client` | Implemented |
| Sandboxed Luau scripting runtime (`mlua`) with memory/CPU limits | `engine-script` | Implemented |
| Loopback HTTP/JSON-RPC 2.0 + bidirectional WebSocket daemon | `engine-server` | Implemented |

## API Reference

When reading the published GitHub Pages site, the generated Rustdoc API documentation for all workspace crates is available alongside this book at **[Rustdoc API Reference](./api/engine_client/index.html)**.
