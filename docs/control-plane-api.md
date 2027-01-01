# Control Plane API (HTTP/JSON-RPC + WebSockets)

`engine-server` is a thin, headless daemon wrapping `engine-client`. It lets a Caido-like web UI, CLI, or external Orchestrator start scans, inspect live telemetry, intervene in real time (pause, throttle, refresh expired auth tokens), and pull results or WASMS-ready HAR 1.2 evidence.

---

## 1. Transport & Authentication

| Channel | Endpoint | Purpose |
| :--- | :--- | :--- |
| **JSON-RPC 2.0 over HTTP** | `POST /rpc` | Idempotent commands, one-off request execution, job creation/lifecycle, paginated query over stored exchanges, HAR/JSONL export. |
| **WebSocket (Bidirectional)** | `GET /ws` | Real-time telemetry snapshots, live exchange metric streaming, safety/circuit-breaker alerts, and low-latency pause/resume/throttle/session-update commands. |
| **Health & Capabilities** | `GET /health` | Liveness check, engine version, supported protocols (`h1`, `h2`, `h3:false`), and active TLS backend (`rustls` / `boring`). |

- **Binding:** Defaults to `127.0.0.1:7742` (loopback-only) with a startup-generated bearer token (`Authorization: Bearer <token>`, or WebSocket subprotocol / first auth frame) so local browser origins cannot drive the engine without authorization.
- **CORS:** Explicitly configured allowlist for the Orchestrator web UI origin.

---

## 2. JSON-RPC 2.0 Methods (`POST /rpc`)

All requests follow standard JSON-RPC 2.0 (`{ "jsonrpc": "2.0", "id": 1, "method": "...", "params": { ... } }`).

Every answer is a JSON-RPC one, also if the HTTP status is not 200. A request that can't be read is answered with `"id": null`:

| HTTP status | `error.code` | When |
| :--- | :--- | :--- |
| 401 | `-32001` | The bearer token is missing or wrong. Nothing else about the request is checked. |
| 413 | `-32600` | The request is larger than `HTTP_ENGINE_MAX_REQUEST_BYTES`. |
| 400 | `-32700` | The body is not JSON. |
| 400 | `-32600` | The body is JSON, but not a JSON-RPC request. |

A method that fails answers with HTTP 200 and one of these:

| `error.code` | When |
| :--- | :--- |
| `-32601` | The method isn't known. |
| `-32602` | The parameters are wrong. |
| `-32004` | The job, session, exchange or WebSocket that was asked for isn't there, whichever method asked. |
| `-32000` | Any other error of the engine. |

An error of the engine has its kind in `error.data.kind`, with the names that `error_kind` has in results, such as `not_found`, `invalid_target`, `scope_blocked` or `transport`. Match on the code and the kind, and show the message to people.

### 2.1 Single Request & Synchronized Batch Execution

| Method | Parameters | Returns | Notes |
| :--- | :--- | :--- | :--- |
| `engine.send` | `{ plan: RequestPlan }` | `ExchangeRecord` | One-off replay (Repeater-style) using structured, raw bytes, or raw frames. |
| `engine.sendBatch` | `{ strategy: SyncStrategy, items: RequestPlan[] }` | `BatchResult` | Synchronous/gated batch (e.g., H1 last-byte sync or H2 single-packet release). |
| `engine.capabilities` | `{}` | `{ protocols, tlsBackends, profiles, criteriaSupport, maxConcurrency }` | Lets the Orchestrator verify `requiredClientTraits` and supported features before launching jobs. |
| `engine.setRateBudgets` | `{ budgets: RateBudget[] }` | `{ ok: true }` | Seeds or updates engine-wide keyed rate budgets (host / slot / global) spanning concurrent jobs. |
| `payloads.put` | `{ items: string[] (base64 or utf8) }` | `{ sha256, count }` | Stores a content-addressed payload set referenced by `PayloadSource::ContentAddressed` for portable, reproducible `ScanJobSpec`s. |
| `payloads.has` | `{ sha256 }` | `{ exists: bool, count? }` | Checks whether the daemon already holds a content-addressed payload set before uploading. |

### 2.2 Scan Job Lifecycle & Runtime Control

| Method | Parameters | Returns | Notes |
| :--- | :--- | :--- | :--- |
| `jobs.expand` | `{ spec: ScanJobSpec }` | `{ requests: RequestPlan[], skipped_targets }` | Builds the requests of a `requests`, `templated` or `multi_templated` job without sending anything, so that a client can check them first. They are in the order in which the job sends them, and `attribution` has the test and the payload. At most 100,000 requests, because they are all in memory at once. |
| `jobs.create` | `{ spec: ScanJobSpec, sink?: SinkConfig }` | `{ jobId, status }` | Compiles and starts (or creates in `paused` state) a scan job—supporting `requests`, `templated`, `batched`, declarative `flow` (`FlowSpec`), or embedded `script` (`ScriptSpec`). Triggers, the health monitor, pacing and `execution` work the same for every kind of job. Refuses templates whose payloads can't be inserted. For `multi_templated`, the error names each such target; `execution.skip_invalid_targets` runs the others and lists the skipped ones in `JobSnapshot.skipped_targets`, unless no target is left. Also refuses a job with more than `HTTP_ENGINE_MAX_JOB_REQUESTS` requests. `execution.max_requests` limits what the job [may send](safety-and-metrics.md#request-limit-of-a-job). |
| `jobs.list` | `{ status?: JobState[] }` | `{ jobs: JobSnapshot[] }` | Every job with progress and health counters, the oldest first. Jobs from before a restart of the daemon are included, see [below](#restarts-and-deletion). |
| `jobs.get` | `{ jobId }` | `JobSnapshot` | Detailed state, effective rate, baseline vs. current latency percentiles, pause reason. `completed`, `failed` and `blocked` count each attempted request once, and each has a stored record. `sent` counts [everything that went out](safety-and-metrics.md#request-limit-of-a-job), also session checks, redirects and repeated requests, which have no record of their own. In a flow that runs once per payload, a failed run doesn't end the job. `failed_runs` counts those, and `run_failures` has the payload, the error and the teardown's error of the first 100. If every run failed, the job is `failed`. A job that stops because of an error is `failed`, and `error` says why. So is a job whose results could not all be stored: `error` then says how many are missing. |
| `jobs.pause` | `{ jobId, reason? }` | `{ ok: true, status }` | Immediately halts new request dispatch while letting in-flight requests drain cleanly. |
| `jobs.resume` | `{ jobId }` | `{ ok: true, status }` | Resumes a user-paused or safety-paused job (resets or relaxes circuit breaker window if requested). |
| `jobs.updateRate` | `{ jobId, rate: RatePolicy }` | `{ ok: true, effectiveRate }` | Hot-updates RPS cap and concurrency without restarting the job. |
| `jobs.updateSessionSlot` | `{ jobId, slotId, update: SessionSlotUpdate, autoResumeSlot?: bool }` | `{ ok: true, reQueuedCount }` | Updates a specific named `SessionSlot`'s placements and cookies (`cookies` replaces all cookies of the slot; after Orchestrator runs a WASMS login Workflow), releasing only that slot's held/re-queued requests. |
| `jobs.getSessionSlot` | `{ jobId, slotId }` | `{ placements, vars, cookies, paused }` | What a slot holds now, so that a borrowed session can go back with its current cookies. It also works for the last 100 jobs that have ended, until the daemon stops. The answer contains credentials. |
| `jobs.cancel` | `{ jobId }` | `{ ok: true, status }` | Stops the job from sending more. Requests that were already sent still get their answers and their records. Until then the state is `running`, with the cancel in `pause_reason`. Once it is `cancelled`, every result is stored and can be read. A job that a trigger aborts ends the same way, as `aborted`. |
| `jobs.delete` | `{ jobId, keepExchangeIds?: ExchangeId[] }` | `{ deleted, kept, purged: bool, bytes }` | Deletes a job that has ended, with its results except those in `keepExchangeIds`. Refuses a job that still runs, and an ID that isn't a result of the job. |
| `storage.purge` | `{}` | `{ purged: bool, bytes }` | Removes deleted data from the files if `jobs.delete` couldn't. |

#### Restarts and deletion

These need a database file (`HTTP_ENGINE_DB`).

A job that was running when the daemon stopped has the state `interrupted` after the next start. It doesn't go on by itself. Its counts come from the stored results, so a request that was sent just before the daemon stopped may be missing. Don't repeat requests that change something without checking this first. Payload sets from `payloads.put` are lost, and a job that refers to one is refused until it was uploaded again.

`purged` says whether deleted data is really gone from the database file and its `-wal`. It is `false` while another process reads the old state of the database. Call `storage.purge` later in that case. The daemon also does so at each start. `bytes` is the size of the database file afterwards. Results that were kept stay readable through `results.*` with the job's ID, although `jobs.get` no longer knows the job. Another `jobs.delete` removes them.

### 2.3 Interactive Managed Sessions (External Programmatic Driver)

For external Orchestrators (TypeScript, Python, Go, or AI workflows) that need arbitrary custom control flow outside the engine while still keeping the engine's Safe-Scan Health Monitor, scope guardrails, TLS/H2 fingerprints, live WebSocket telemetry, and `ExchangeSink` persistence:

| Method | Parameters | Returns | Notes |
| :--- | :--- | :--- | :--- |
| `sessions.open` | `{ name, execution, rate, safety, retention, sink? }` | `{ sessionId, jobId }` | Opens a managed interactive session visible as a live job on `/ws`. |
| `sessions.send` | `{ sessionId, plan: RequestPlan }` | `ExchangeRecord` | Executes one step through the session's pool, health monitor, and sink. |
| `sessions.batch` | `{ sessionId, strategy: SyncStrategy, items: RequestPlan[] }` | `BatchResult` | Executes a synchronized gate inside the managed session. |
| `sessions.close` | `{ sessionId }` | `{ ok: true, summary }` | Closes the session, releases pinned resources, and flushes sinks. |

*(Sessions can also be driven over `/ws` using `type: "session_send"` / `type: "session_batch"` for lower per-step latency.)*

### 2.4 Result Querying & WASMS Evidence Export

When a job runs with `SqliteSink` enabled, the UI and external Analyzer can query massive scan tables without holding everything in browser RAM:

| Method | Parameters | Returns | Notes |
| :--- | :--- | :--- | :--- |
| `results.query` | `{ jobId, statusCode?, interactionId?, stateId?, parameterName?, testCaseId?, structureHash?, isBaseline?, hasTriggerHits?, hasError?, errorKind?, afterSequence?, limit?, offset? }` | `{ rows: ExchangeSummary[] }` | Rows in the order of their `sequence`, with metrics, hashes and attribution. All conditions given must hold, and an unknown name is an error. The names also work in snake case, which the rows use. To page through many rows, pass the last `sequence` as `afterSequence`. |
| `results.getExchange` | `{ jobId, exchangeId, includeRawWire?: bool }` | `ExchangeRecord` | Fetch full request/response headers, body, timings, attribution, anomalies, and raw wire bytes for one row. |
| `results.summary` | The conditions of `results.query`, and `groupBy?: ("status" \| "error" \| "bodySha256" \| "simhash" \| "structureHash" \| "headerNamesHash" \| "interactionId" \| "stateId" \| "parameterName" \| "testCaseId")[]`, `order?: "asc" \| "desc"` | `{ total, byStatus, uniqueBodies, buckets }` | One bucket for each combination of the fields in `groupBy`: `{ key, count, firstExchangeId, firstSequence }`. The largest come first, or the rarest with `"order": "asc"`. `limit` and `offset` apply to the buckets. |
| `results.exportHar` | `{ jobId, exchangeIds?: ExchangeId[], redaction?: WasmsRedactionRules, includeWireAttachments?: bool }` | `{ entries: HarEntry[], hashes: string[], wireAttachments?: WireAttachment[] }` | Produces canonical HAR 1.2 entries + `sha256:` hashes validated against `@wasms/core` test vectors, using `@wasms/core` `toExchange` redaction shapes (default: unredacted per WASMS ADR 0022) plus optional raw-wire / gate-timing attachments. |

---

## 3. Bidirectional WebSocket Protocol (`GET /ws`)

### 3.1 Client → Engine Messages (Subscriptions & Instant Commands)

```jsonc
// 1. Subscribe to one or more jobs (or "*" for global dashboard)
{
  "type": "subscribe",
  "jobIds": ["job_01J..."],
  "channels": ["telemetry", "lifecycle", "safety", "exchanges"],
  "exchangeMode": "metrics_only",   // "metrics_only" | "matched_full" | "full"
  "telemetryIntervalMs": 500
}

// 2. Live control command directly over WS
{
  "type": "command",
  "requestId": "cmd_42",
  "action": "pause",                // "pause" | "resume" | "update_rate" | "update_session" | "cancel"
  "jobId": "job_01J...",
  "payload": { "reason": "operator_inspection" }
}
```

> **Backpressure protection:** In high-speed scans (e.g., 500+ RPS), `exchangeMode: "metrics_only"` streams compact `ExchangeSummary` frames (status, timings, lengths, hashes, applied payload IDs, trigger hits) batched every 100–250 ms rather than megabytes of raw bodies. Full bodies are fetched on demand via `results.getExchange` or streamed only when `matched_full` matches a `TriggerRule`.

### 3.2 Engine → Client Events

#### A. Periodic Telemetry Frame (`telemetry`)

```jsonc
{
  "type": "telemetry",
  "jobId": "job_01J...",
  "ts": "2026-12-17T12:30:05.500Z",
  "state": "running",
  "progress": {
    "completed": 4210,
    "total": 10000,
    "inFlight": 16,
    "failed": 3,
    "triggerHits": 14
  },
  "throughput": {
    "currentRps": 48.2,
    "configuredRps": 50.0,
    "effectiveConcurrency": 16,
    "bytesSentTotal": 3145728,
    "bytesRecvTotal": 89128960
  },
  "health": {
    "baselineTtfbMs": { "p50": 42.1, "p95": 78.4 },
    "windowTtfbMs":   { "p50": 46.8, "p95": 84.2 },
    "latencyDriftRatio": 1.11,
    "windowErrorRate": 0.002,
    "window429Count": 0,
    "circuitState": "closed"        // "closed" | "throttled" | "open_paused"
  }
}
```

#### B. Safety / Circuit-Breaker Event (`safety_alert`)

```jsonc
{
  "type": "safety_alert",
  "jobId": "job_01J...",
  "ts": "2026-12-17T12:30:18.120Z",
  "severity": "critical",
  "rule": "latency_drift",
  "actionTaken": "paused",          // "warned" | "throttled" | "paused" | "aborted"
  "details": {
    "baselineP50Ms": 42.1,
    "windowP50Ms": 215.7,
    "driftRatio": 5.12,
    "thresholdRatio": 3.0,
    "sampleCount": 30
  }
}
```

#### C. Per-Slot Auth-Expired Event (`slot_auth_expired`)

Enables closed-loop multi-actor session maintenance between `http-engine` and an Orchestrator running WASMS login Workflows—pausing **only** the expired slot while other roles continue scanning:

```jsonc
{
  "type": "slot_auth_expired",
  "jobId": "job_01J...",
  "slotId": "customer-a",
  "stateId": "st_01M8QEDC0C...",
  "ts": "2026-12-17T12:31:02.004Z",
  "reason": "Session verification check failed (GET /me returned 401; expected 200)",
  "heldRequestCount": 4,
  "awaitingAction": "update_session_slot"
}
```

The Orchestrator catches `slot_auth_expired`, executes the WASMS `State.establishedBy` login Workflow for `stateId`, calls `jobs.updateSessionSlot` with the refreshed placements/cookies, and the engine automatically retries the held requests and resumes slot `"customer-a"`.

#### D. Live Exchange Summaries (`exchange_summary`)

One message for each exchange, for clients that subscribe to the `exchanges` channel. With full exchanges, the type is `exchange` and the whole record is in `record`. An analysis should read `results.query` or `results.summary` instead.

```jsonc
{
  "type": "exchange_summary",
  "jobId": "job_01J...",
  "item": {
    "exchange_id": "ex_01J...",
    "sequence": 4211,
    "status_code": 500,
    "protocol": "http/2",
    "ttfb_us": 61200,
    "total_us": 63400,
    "response_body_bytes": 184,
    "body_sha256": "a1b2c3...",
    "trigger_hits": ["server-error"]
  }
}
```

#### E. Dropped Messages (`lagged`)

The daemon holds about 1,000 messages for a client that reads slower than they come, and drops the oldest after that. The client is told how many it missed, and goes on getting the later ones. The number counts all messages of the daemon, also those of jobs and channels that the client didn't subscribe to. The results are all in the database, so read `results.query` for what was missed.

```jsonc
{ "type": "lagged", "missed": 3977 }
```
