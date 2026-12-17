# `http-engine`

A low-level, high-precision **HTTP/1.1, HTTP/2, and (planned) HTTP/3 execution engine** written in Rust, designed to serve both as an embeddable library and as a real-time controllable scanning backend for a broader web application security testing ecosystem.

---

## Position in the Ecosystem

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
              │  • Timing & Gate Sync        │
              │  • Safe-Scan Health Monitor  │
              └──────────────┬───────────────┘
                             │ ExchangeSink (Stream / SQLite / JSONL / HAR 1.2)
                             ▼
              ┌──────────────────────────────┐
              │   Analyzer / Diff Engine     │  (Baseline clustering, anomaly
              │   & WASMS Write-Back         │   detection, Finding generation)
              └──────────────────────────────┘
```

Aligned with **WASMS ADR 0019** (*Testing and orchestration live outside WASMS*):
- **`http-engine` owns execution fidelity:** raw/non-RFC wire framing, low-level TCP/TLS control, browser fingerprint emulation profiles, synchronized timing gates (last-byte sync, H2 single-packet release), high-volume job execution, per-exchange metrics extraction, and live safe-scan guardrails.
- **The Orchestrator owns intent:** combining WASMS models with test cases into declarative `ScanJobSpec`s, managing authentication workflows, and presenting a real-time Caido-like UI.
- **The Analyzer owns interpretation:** clustering responses, detecting anomalies/diffs, and writing Observations, Findings, and HAR 1.2 Evidence back to WASMS.

---

## Documentation Index

| Document | Contents |
| :--- | :--- |
| [Architecture](docs/architecture.md) | Workspace crate layout, sans-IO protocol stack (H1/H2 + H3/WS placeholders), pluggable TLS & browser fingerprinting, and execution-vs-analysis boundary. |
| [Rust Library API](docs/rust-api.md) | Ergonomic defaults + low-level escape hatches: `WireRequest`, `InsertionPoint`, `HttpEngine`, `PinnedConnection`, `RequestBatch` gates, `ScanJobSpec`, `ExchangeSink`, and usage examples. |
| [Multi-Step Flows & Scripting](docs/workflows-and-scripting.md) | Ordered stateful `FlowSpec`s (extractors, transforms, conditionals, mixed gates, teardown), native Rust `ScanProgram`/`ScanContext`, sandboxed `engine-script` (Turbo Intruder-style), and interactive remote sessions. |
| [Control Plane API](docs/control-plane-api.md) | Daemon HTTP/JSON-RPC commands, bidirectional WebSocket protocol for live telemetry & pause/resume/throttle control, interactive sessions, auth-expiry handoff, and HAR 1.2 export. |
| [Safety Monitor & Metrics](docs/safety-and-metrics.md) | Safe-Scan health monitor / circuit breaker (latency drift, error spikes, WAF/rate-limit triggers), full per-exchange metric schema, and bounded retention rules. |
| [Implementation Roadmap](docs/roadmap.md) | Phased build plan (Milestones 1–6), verification strategy, and local protocol/timing test harness. |

---

## Planned Cargo Workspace

```text
http-engine/
├── Cargo.toml
├── docs/
└── crates/
    ├── engine-core/         # WireRequest/Response, InsertionPoint, ExchangeRecord, Metrics, Traits
    ├── engine-transport/    # TCP/UDP (socket2), DNS override, TlsConnector + FingerprintProfile, Proxy
    ├── engine-h1/           # Sans-IO HTTP/1.1 raw serializer, tolerant parser, last-byte sync
    ├── engine-h2/           # Unified sans-IO HTTP/2 frame & HPACK codec, single-packet sync, H2 profiles
    ├── engine-h3/           # Placeholder traits & types for QUIC/HTTP/3 (quinn / quiche)
    ├── engine-ws/           # Placeholder traits & upgrade handoff for future WebSocket engine
    ├── engine-client/       # Connection pool, Gate scheduler, Flow/Job runner, ScanContext, Safe-Scan monitor, Sinks
    ├── engine-script/       # Optional sandboxed scripting runtime (Luau / JS) over ScanContext
    └── engine-server/       # Thin HTTP/JSON-RPC + WebSocket daemon wrapping engine-client
```
