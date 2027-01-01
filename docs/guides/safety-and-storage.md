# Safe-Scan Health Monitoring, Scope & Sinks

`http-engine` separates **safe execution** from **post-scan analysis**: the engine enforces strict guardrails in real time while streaming structured, indexed exchange records to pluggable sinks.

---

## Pre-Send Guardrails (`ScopeGuardrail` & `SafetyClass`)

Configure `ScopeGuardrail` on `HttpEngineBuilder::with_scope_guardrail(...)`:

- **`allowlist` (regexes):** If non-empty, every request URL—including every followed redirect hop and every WebSocket upgrade URL—must match at least one allowlist regex.
- **`excludes` (regexes):** Any matching URL is immediately blocked with `EngineError::ScopeBlocked` (e.g., `/logout`, `/admin/delete`).
- **`max_safety_class`:** Enforces a ceiling across `Safe < StateChanging < Destructive < ExternalSideEffect`. Requests exceeding the ceiling fail locally with `EngineError::SafetyClassExceeded`.

---

## Safe-Scan Health Monitor & Circuit Breaker

Attach a `SafetyPolicy` to any `ScanJobSpec` to protect target stability automatically:

- **Per-endpoint latency drift (`LatencyDriftRule`):** Calibrates baseline TTFB (`p50` or `p95`) per `baseline_key`, monitors a rolling window, and automatically transitions the job to `Throttle` or `Pause` (`EngineEvent::SafetyAlert`) when latency drifts beyond the configured multiplier or absolute delta.
- **Time-based check exemptions:** Requests marked with `expected_delay` (e.g., a deliberate 5-second sleep probe) or `exclude_from_drift = true` never poison the latency baseline or trigger false pauses.
- **Error / 5xx / 429 & custom WAF triggers:** Monitors sliding error rates, honors `Retry-After` headers (no request of the job is sent until the time is over, and a job without a rate limit then steps down from the rate at which it was sending), and evaluates custom `TriggerRule`s (using WASMS `Criterion`, e.g., matching a WAF header like `X-ShieldWall: block`) to tag, pin evidence, pause a slot, or pause/abort the job.
- **Engine-wide keyed `RateBudgetManager`:** Shares RPS budgets across concurrent jobs by `Global`, `Host(host)`, or `SessionSlot(slot_id)`.

---

## Pluggable `ExchangeSink`s

Every executed exchange emits an `ExchangeRecord` containing split timings, wire & decoded byte counts, SHA-256, SimHash, header-names hash, JSON/HTML `structure_hash`, `ParseAnomaly` list, and typed WASMS `Attribution`.

| Sink | Use Case |
| :--- | :--- |
| **`SqliteSink`** | Production WAL-mode SQLite database with indexed metric columns, typed `Attribution` columns, JSON full-record blobs, `job_checkpoints` with the name, state and policies of each job, and filtered pagination (`query_summaries`). Only the owner can read the files. The checkpoints leave out requests, payloads, sessions and proxies because those can hold credentials. The recorded exchanges do contain them. `delete_job` deletes the results of a job, and `purge` removes them from the files. |
| **`HarSink`** | Writes canonical **WASMS-compatible HAR 1.2** JSONL entries with deterministic `sha256:` hashes (excluding volatile timings) and declarative `WasmsRedactionRules` (redacting cookies, sensitive headers, and query params with audit `RedactionNote`s). |
| **`JsonlSink`** | Append-only newline-delimited full `ExchangeRecord` JSON for streaming pipelines. |
| **`ChannelSink`** | Bounded async Tokio channel for real-time in-process consumers or WebSocket fanout. |
| **`MemorySink`** | Lightweight in-memory collector for unit tests and small embedded scans. |
| **`FanoutSink`** | Composes multiple sinks concurrently (e.g., `SqliteSink` + `HarSink` + `ChannelSink`). |

### Bounded Retention & Decompression-Bomb Protection

`BodyCollector` streams `gzip`, `deflate`, and `brotli` responses through a hard **`max_decoded_body_bytes`** cap (default 16 MiB) while storing at most `max_response_body_bytes` (default 256 KiB) in memory/sinks—computing exact SHA-256, SimHash, and line/word counts across the decoded stream without unbounded RAM growth.
