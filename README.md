# `http-engine`

[![Docs & API Reference](https://img.shields.io/badge/docs-GitHub%20Pages-blue)](https://ryarmst.github.io/http-scan-engine/)

A low-level, high-precision **HTTP/1.1, HTTP/2, HTTP/3 (QUIC), and WebSocket execution engine** written in Rust. Designed both as an embeddable Rust library and as a real-time controllable headless daemon (`engine-server`) for web application security testing ecosystems (such as WASMS + an Orchestrator/UI + external Analyzers).

---

## Key Capabilities

- **Multi-Protocol Raw & Structured Wire Fidelity**
  - **HTTP/1.1 (`engine-h1`)**: Sans-IO serializer (`FixupPolicy::standard()` vs. `FixupPolicy::verbatim()`), raw byte escape hatches, pipelining, tolerant response parsing with `ParseAnomaly` recording, and `101 Switching Protocols` stream upgrade handoff.
  - **HTTP/2 (`engine-h2`)**: Unified sans-IO RFC 7541 HPACK (with Huffman + non-RFC raw header bytes), 9-byte binary frame codec supporting arbitrary/unknown frames, `h2c` prior knowledge, and browser `Http2Profile` fingerprinting.
  - **HTTP/3 (`engine-h3`)**: Pure-Rust QUIC (`quinn` + `rustls-ring`) with sans-IO RFC 9000 varints, RFC 9114 HTTP/3 frames (including GREASE & unknown frames), RFC 9204 QPACK, `Http3Profile`, and RFC 9221 QUIC DATAGRAMs.
  - **WebSockets (`engine-ws`)**: Sans-IO RFC 6455 frame engine over `engine-h1`'s `UpgradedStream` with raw opcode/RSV/masking/fragmentation control and synchronized multi-frame bursts.
- **Synchronized Timing Gates (`RequestBatch`)**
  - `Http1LastByteSync` (N parallel sockets withholding final byte(s) across a barrier), `Http2SinglePacket` (K streams closed in one contiguous write + optional Linux `TCP_CORK`), `Http3Burst` (K QUIC streams coalesced simultaneously), `Concurrent`, and `Paced`.
- **Browser TLS & Protocol Fingerprinting**
  - Composite `ClientFingerprintProfile` presets (`chrome`, `firefox`, `safari`) aligning TLS ClientHello cipher/curve preferences, `Http2Profile`, `Http3Profile`, and default header ordering—plus opt-in BoringSSL impersonation (`--features tls-boring`).
- **Stateful Scanning, Flows & Sandboxed Scripting**
  - Chained `InsertionPoint` locators (HTTP, Query, Cookie, JSON Pointer, XML path, GraphQL variable/inline arg, Base64/URL/JWT decode layers) and post-insertion `DerivedField` pipelines (HMAC-SHA256, PKCE S256, SHA-256, UUID/ULID, timestamps).
  - Declarative `FlowSpec`s, named multi-actor `SessionSlot`s with single-flight `verify_session`, native Rust `ScanProgram`s, and sandboxed **Luau (`engine-script`)** scripts with memory/CPU caps.
- **Safe-Scan Guardrails, Performance & Pluggable Sinks**
  - Concurrent HTTP/2 & HTTP/3 pool multiplexing with cold dial coalescing, cached TLS `ClientConfig` & TTL DNS, dynamically resizable concurrency gates, and closed-loop **`AutoTunePolicy`** (AIMD + latency-knee backoff) to find maximum safe throughput automatically.
  - Hard `ScopeGuardrail` (allowlist, excludes, `SafetyClass` ceiling), per-endpoint latency-drift `HealthMonitor` & circuit breaker, keyed `RateBudgetManager`, and batched WAL-mode `SqliteSink`, WASMS-canonical `HarSink`, `JsonlSink`, `ChannelSink`, and `FanoutSink`.
- **Real-Time Control Plane (`engine-server`)**
  - Loopback-bound HTTP/JSON-RPC 2.0 (`POST /rpc`) + bidirectional WebSocket (`GET /ws`) for live telemetry, interactive HTTP/WebSocket sessions, hot rate updates, and pause/resume control.

---

## Ecosystem Architecture

```text
┌─────────────────────────┐      ┌──────────────────────────┐
│   WASMS Surface Model   │      │   Test Case / Payload    │
│ (Endpoints, Controls,   │      │       Database           │
│  Workflows, Evidence)   │      │  (Checks, Templates)     │
└────────────┬────────────┘      └─────────────┬────────────┘
             │                                 │
             └───────────────┬─────────────────┘
                             ▼
              ┌──────────────────────────────┐
              │   Orchestrator & Web UI      │  ◄── Real-time control &
              │  (Compiles WASMS + Cases     │      telemetry (HTTP/JSON-RPC
              │   into ScanJobSpecs)         │      + WebSockets)
              └──────┬───────────────▲───────┘
                     │ Job Specs &   │ Live Events,
                     │ Commands      │ Metrics & Controls
                     ▼               │
              ┌──────────────────────┴───────┐
              │       http-engine            │  ◄── THIS PROJECT
              │  (Rust Core + Thin Daemon)   │      "Requests/Jobs in,
              │  • Raw & Structured H1/H2/H3 │       Exchanges + Metrics out"
              │  • WebSockets & Timing Gates │
              │  • Safe-Scan Health Monitor  │
              └──────────────┬───────────────┘
                             │ ExchangeSink (Stream / SQLite / JSONL / HAR 1.2)
                             ▼
              ┌──────────────────────────────┐
              │   Analyzer / Diff Engine     │  (Baseline clustering, anomaly
              │   & WASMS Write-Back         │   detection, Finding generation)
              └──────────────────────────────┘
```

---

## Quick Start

### Build & Run Tests

```bash
# Build the entire workspace
cargo build --workspace

# Run the hermetic offline test suite (all local loopback protocol & safety tests)
cargo test --workspace

# Run Clippy with warnings denied
cargo clippy --workspace --all-targets -- -D warnings
```

### Send a Request in Rust

```rust
use engine_client::{HttpEngine, HttpEngineBuilder};
use engine_core::{ClientFingerprintProfile, RequestPlan, Target, WireRequest};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let engine = HttpEngineBuilder::new().build()?;

    let mut plan = RequestPlan::new(
        Target::https("example.com", 443),
        WireRequest::get("/").with_header("Accept", "text/html"),
    );
    plan.options.client_fingerprint = Some(ClientFingerprintProfile::chrome());

    let record = engine.send(plan).await?;
    println!(
        "{:?} {} ({} bytes, ttfb={:?})",
        record.metrics.protocol,
        record.metrics.status_code.unwrap_or(0),
        record.metrics.response_body_decoded_bytes,
        record.metrics.timings.ttfb,
    );
    Ok(())
}
```

### Run the Headless Daemon

```bash
HTTP_ENGINE_BIND=127.0.0.1:7742 \
HTTP_ENGINE_TOKEN=dev-secret \
HTTP_ENGINE_DB=./scan.sqlite \
cargo run -p engine-server
```

---

## Workspace Layout

```text
http-engine/
├── Cargo.toml
├── book.toml                # mdBook configuration for GitHub Pages
├── .github/workflows/
│   └── docs.yml             # Builds mdBook + cargo doc and deploys to GitHub Pages
├── docs/                    # Human-readable guides + design specifications
└── crates/
    ├── engine-core/         # WireRequest/Response, InsertionPoint, DerivedField, Metrics, Scan IR v1
    ├── engine-transport/    # socket2 TCP, DNS override, RustlsConnector, BoringTlsConnector, Proxies
    ├── engine-h1/           # Sans-IO HTTP/1.1 raw serializer, tolerant parser, upgrade handoff, last-byte sync
    ├── engine-h2/           # Unified sans-IO HTTP/2 frame & HPACK codec, single-packet sync, H2 profiles
    ├── engine-h3/           # Pure-Rust QUIC (quinn) + sans-IO RFC 9114 HTTP/3 & RFC 9204 QPACK, H3 burst
    ├── engine-ws/           # Sans-IO RFC 6455 WebSocket engine over UpgradedStream, raw frames & bursts
    ├── engine-client/       # Connection pool, Gates, Flow/Job runner, SessionSlots, HealthMonitor, Sinks
    ├── engine-script/       # Sandboxed Luau scripting runtime (mlua) over ScanContext
    └── engine-server/       # Thin HTTP/JSON-RPC 2.0 + WebSocket control-plane daemon (axum)
```

---

## Documentation

The full user guide and Rustdoc API reference are published automatically to GitHub Pages on every push to `main`:

- **Getting Started:** [docs/getting-started.md](docs/getting-started.md)
- **User Guides:**
  - [Protocols & Raw Wire Fidelity](docs/guides/protocols-and-wire.md)
  - [Synchronized Timing Attacks & Gates](docs/guides/timing-and-gates.md)
  - [Browser Fingerprinting & TLS Impersonation](docs/guides/fingerprinting-and-tls.md)
  - [Flows, SessionSlots & Sandboxed Luau Scripting](docs/guides/flows-and-scripting.md)
  - [Safe-Scan Monitoring, Scope & Sinks](docs/guides/safety-and-storage.md)
  - [Performance, Concurrency & Auto-Tuning](docs/guides/performance-and-autotune.md)
  - [Control-Plane Daemon Usage](docs/guides/daemon-usage.md)
- **Design Specifications:** [Architecture](docs/architecture.md) · [Rust API](docs/rust-api.md) · [Workflows & Scripting](docs/workflows-and-scripting.md) · [Control Plane API](docs/control-plane-api.md) · [Safety & Metrics](docs/safety-and-metrics.md) · [Roadmap](docs/roadmap.md)
