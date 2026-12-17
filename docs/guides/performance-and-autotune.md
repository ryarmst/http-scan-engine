# Performance, Concurrency & Auto-Tuning

`http-engine` is tuned for high-throughput security scanning out of the box while giving you full control over parallelism, connection multiplexing, OS worker threads, and closed-loop automatic rate tuning.

---

## Built-In Performance Architecture

- **True Concurrent HTTP/2 & HTTP/3 Multiplexing + Dial Coalescing:**
  - `ConnectionPool` shares active `H2MultiplexClient` (background single-actor driver with coalesced frame writes) and `QuinnH3Connection` instances across up to `max_streams_per_h2_conn` / `max_streams_per_h3_conn` (default `100`) concurrent in-flight streams per connection.
  - Per-`PoolKey` dial coalescing ensures that when a burst of workers hits a cold HTTP/2 or HTTP/3 target simultaneously, only **one** TLS/QUIC handshake is dialed and all waiting workers immediately multiplex over it.
- **Cached TLS `ClientConfig` & Root CA Store:**
  - `engine-transport` caches the default `RootCertStore` (`OnceLock`) and caches `Arc<rustls::ClientConfig>` per `(TlsProfile, ALPN)`—eliminating repeated CA parsing and preserving TLS 1.3 session resumption tickets across dials.
- **TTL DNS Cache:**
  - Both TCP (`engine-transport`) and QUIC (`engine-h3`) share a 30-second TTL DNS cache (`resolve_host_cached`), bypassed whenever explicit `Target::with_resolve_override` IP pinning is used.
- **Dedicated Batched `SqliteSink` Writer:**
  - `SqliteSink` offloads JSON serialization and WAL-mode SQLite writes to a dedicated OS writer thread committing up to `256` exchanges per `BEGIN IMMEDIATE … COMMIT` transaction using cached prepared statements, while enforcing strict read-your-own-writes consistency via flush barriers before queries.
- **Bounded Memory Job Runner:**
  - `run_concurrent_plans` drains finished tasks continuously via `tokio::task::JoinSet` and acquires permits through `DynamicConcurrencyGate`, keeping memory `O(max_concurrency)` and allowing live mid-job concurrency resizing.

---

## Tuning Concurrency, Pools & Threads

### Rust Library (`HttpEngineBuilder` & `RatePolicy`)

```rust
use std::time::Duration;
use engine_client::HttpEngineBuilder;
use engine_core::RatePolicy;

let engine = HttpEngineBuilder::new()
    .with_max_idle_per_host(64)       // Keep-alive HTTP/1.1 sockets per host
    .with_max_streams_per_h2_conn(100) // Max concurrent H2 streams before opening a 2nd socket
    .with_max_streams_per_h3_conn(100) // Max concurrent QUIC streams per H3 connection
    .build()?;

// Fixed rate + concurrency + random jitter:
let fixed = RatePolicy::rps(250.0)
    .with_max_concurrency(48)
    .with_jitter(Duration::from_millis(5));
```

You can also hot-update **both** `requests_per_second` and `max_concurrency` on a running job via `JobHandle::update_rate(new_policy)` or daemon JSON-RPC `jobs.updateRate`.

### Headless Daemon (`engine-server`) Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `HTTP_ENGINE_WORKER_THREADS` | CPU core count | Explicit Tokio OS worker thread count. |
| `HTTP_ENGINE_MAX_IDLE_PER_HOST` | `64` | Max pooled idle HTTP/1.1 keep-alive connections per host key. |
| `HTTP_ENGINE_MAX_H2_STREAMS` | `100` | Max concurrent streams per shared HTTP/2 connection. |
| `HTTP_ENGINE_MAX_H3_STREAMS` | `100` | Max concurrent streams per shared HTTP/3 QUIC connection. |

---

## Closed-Loop Auto-Tuning (`AutoTunePolicy`)

When you want the **fastest safe request rate** without manually guessing concurrency or RPS ceilings, enable `AutoTunePolicy` on `RatePolicy`:

```rust
use engine_core::{AutoTunePolicy, RatePolicy};

// Quick default: auto-tune up to 64 concurrent in-flight requests
let rate = RatePolicy::auto_tuned(64);

// Or customize thresholds explicitly:
let custom_rate = RatePolicy::default().with_auto_tune(AutoTunePolicy {
    enabled: true,
    initial_concurrency: 4,
    min_concurrency: 1,
    max_concurrency: 128,
    max_rps: Some(500.0),           // Optional hard RPS cap
    calibration_samples: 10,        // Baseline TTFB calibration window
    latency_knee_multiplier: 1.75,  // Proactive backoff at 1.75x baseline p95 TTFB
    latency_knee_min_ms: 25,        // Ignore sub-25ms jitter on fast local targets
    slow_start_multiplier: 1.5,     // Exponential ramp until first knee/limit
    additive_step: 2,               // AIMD steady-state ramp
    latency_backoff_factor: 0.85,   // Gentle step-down on latency knee
    error_backoff_factor: 0.5,      // Immediate halving on 429/503/transport error
    probe_interval_ms: 500,
    cooldown_after_limit_ms: 3000,
});
```

### How `AutoTuneController` Converges

1. **Baseline Calibration:** Starts at `initial_concurrency` and measures median baseline TTFB over `calibration_samples` clean responses (respecting `exclude_from_drift` and `expected_delay` exemptions).
2. **Slow-Start Ramp:** Multiplies concurrency by `slow_start_multiplier` every `probe_interval_ms` while responses are healthy and below the latency knee.
3. **Proactive Latency-Knee Backoff:** If window `p95` TTFB exceeds `baseline * latency_knee_multiplier` (and rises by at least `latency_knee_min_ms`), switches to steady-state AIMD and gently multiplies concurrency by `latency_backoff_factor` *before* server errors occur.
4. **Throughput-Plateau Guard:** In steady-state AIMD, stops ramping concurrency once observed `completed/sec` flattens—avoiding wasteful queue buildup.
5. **Reactive Hard-Limit Backoff:** On `429 Too Many Requests`, `503 Service Unavailable`, or transport errors, immediately multiplies concurrency by `error_backoff_factor`, honors `Retry-After` + `cooldown_after_limit_ms`, records a learned soft ceiling (`0.85 × pre-limit`), and slowly re-probes after consecutive clean windows.
6. **Live Telemetry:** Every adjustment emits `EngineEvent::AutoTuneAdjusted` on the WebSocket `telemetry` channel and updates `HealthSnapshot.current_concurrency` and `HealthSnapshot.observed_rps`.
