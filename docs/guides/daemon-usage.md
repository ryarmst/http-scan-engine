# Control-Plane Daemon (JSON-RPC & WebSockets)

`engine-server` wraps `engine-client`, `engine-script`, and `engine-ws` in a lightweight, loopback-bound Axum daemon designed to be driven by a web UI (such as a Caido-style Orchestrator), CLI tools, or autonomous agents.

## Running the Daemon

| Environment Variable | Default | Description |
| :--- | :--- | :--- |
| `HTTP_ENGINE_BIND` | `127.0.0.1:7742` | Listen socket address (loopback recommended). With port `0` the system chooses a free port, and the first line of the output has the address that was bound. |
| `HTTP_ENGINE_TOKEN` | Random ULID printed at startup | Shared bearer token required on `/rpc` and `/ws`. |
| `HTTP_ENGINE_DB` | In-memory SQLite | Path to persistent WAL-mode SQLite file. |
| `HTTP_ENGINE_MAX_JOB_REQUESTS` | `10000000` | `jobs.create` refuses a job with more requests. They are counted before any is built. |
| `HTTP_ENGINE_MAX_REQUEST_BYTES` | `268435456` (256 MiB) | `/rpc` refuses a larger request with HTTP 413. Payload lists and jobs with their requests written out come this way. |
| `HTTP_ENGINE_WORKER_THREADS` | CPU core count | Explicit Tokio OS worker thread count. |
| `HTTP_ENGINE_MAX_IDLE_PER_HOST` | `64` | Max pooled idle HTTP/1.1 keep-alive connections per host key. |
| `HTTP_ENGINE_MAX_H2_STREAMS` | `100` | Max concurrent streams per shared HTTP/2 connection. |
| `HTTP_ENGINE_MAX_H3_STREAMS` | `100` | Max concurrent streams per shared HTTP/3 QUIC connection. |

On Ctrl+C or `SIGTERM`, the daemon writes the results that are still queued for the database, and ends. Jobs that were running are `interrupted` after the next start.

```bash
HTTP_ENGINE_BIND=127.0.0.1:7742 \
HTTP_ENGINE_TOKEN=dev-secret \
HTTP_ENGINE_DB=./runs.sqlite \
cargo run -p engine-server
```

## HTTP Endpoints

- **`GET /health`** (unauthenticated): Returns daemon version, `scanIrVersion`, enabled protocols (`http1`, `http2`, `http3`, `websocket`), active TLS backend, and supported script languages.
- **`POST /rpc`** (`Authorization: Bearer <token>`): JSON-RPC 2.0 command endpoint.
- **`GET /ws`** (`Authorization: Bearer <token>` or `?token=<token>`): Bidirectional WebSocket for real-time event streaming and instant job control.

---

## JSON-RPC 2.0 Method Reference

### Engine & Payloads
- `engine.capabilities` — Returns supported protocols, TLS backends, HTTP/2 & HTTP/3 profiles, script languages, and criteria kinds.
- `engine.send` (`{ plan }`) — Executes a single `RequestPlan` and returns the full `ExchangeRecord`.
- `engine.sendBatch` (`{ strategy, items }`) — Executes a synchronized `RequestBatch` (`Concurrent`, `Paced`, `Http1LastByteSync`, `Http2SinglePacket`, `Http3Burst`).
- `engine.setRateBudgets` (`{ budgets }`) — Updates engine-wide keyed rate budgets.
- `payloads.put` (`{ items }`) / `payloads.has` (`{ sha256 }`) — Content-addressed payload store for deduplicating large wordlists across jobs.

### Scan Jobs & Live Control
- `jobs.create` (`{ spec }`) — Starts a `ScanJobSpec` (`Requests`, `Templated`, `MultiTemplated`, `Batched`, `Flow`, or Luau `Script`) and returns `{ jobId }`.
- `jobs.list` / `jobs.get` (`{ jobId }`) — Lists jobs and live `JobSnapshot`s (progress, health, paused slots). A job that was cut off by a restart is `interrupted`.
- `jobs.pause` / `jobs.resume` / `jobs.cancel` (`{ jobId }`) — Live job lifecycle control.
- `jobs.delete` (`{ jobId, keepExchangeIds? }`) / `storage.purge` — Delete a job that has ended, and give the space back. See [Restarts and deletion](../control-plane-api.md#restarts-and-deletion).
- `jobs.updateRate` (`{ jobId, rate }`) — Hot-updates RPS and concurrency without restarting the job.
- `jobs.updateSessionSlot` (`{ jobId, update }`) — Injects refreshed credentials into a paused `SessionSlot` and resumes held requests.

### Interactive HTTP & WebSocket Sessions
- `sessions.open` (`{ name?, scope?, cookieJar? }`) — Opens a stateful managed HTTP session (for Python/TypeScript drivers or interactive agents).
- `sessions.send` (`{ sessionId, plan }`) / `sessions.batch` (`{ sessionId, strategy, items }`) / `sessions.close` (`{ sessionId }`).
- `ws.connect` (`{ target, path, wsOptions?, connectOptions? }`) — Opens a live RFC 6455 WebSocket session (`engine-ws`) through the engine's proxy/TLS/guardrail stack and returns `{ wsId, handshake }`.
- `ws.send` (`{ wsId, frame }`) — Sends a text, binary, control, or raw WebSocket frame.
- `ws.sendBurst` (`{ wsId, frames, useTcpCork? }`) — Sends multiple WebSocket frames in one synchronized socket write.
- `ws.recv` (`{ wsId, timeoutMs? }`) — Reads the next WebSocket frame with nanosecond receive timestamp.
- `ws.close` (`{ wsId, code?, reason? }`) — Cleanly closes the WebSocket session.

### Results & Evidence Export
- `results.query` (`{ filter }`) — Paginated, indexed metric queries against `SqliteSink` (filter by `job_id`, `status_code`, `interaction_id`, `state_id`, `is_baseline`, `has_trigger_hits`, `has_error`, `error_kind`, `test_case_id`, `parameter_name`, `structure_hash`). Each row names its `test_case_id`, `payload_set_id` and `payload_index`. `payload_hash` identifies the payload itself, also in another job. Rows with the same `structure_hash` have JSON or HTML bodies that differ only in their values, and rows with the same `header_names_hash` have the same headers. An unknown job is an error. Requests that failed or were blocked have rows too, with an `error_kind` such as `timeout`, `connection_closed` or `scope_blocked`. `resent` marks requests that were [sent twice](../safety-and-metrics.md#reused-connections).
- `results.getExchange` (`{ exchangeId }`) — Fetches the full stored `ExchangeRecord` JSON.
- `results.exportHar` (`{ jobId, redaction? }`) — Exports WASMS-canonical HAR 1.2 JSON exchanges with optional cookie/header redaction.

---

## Bidirectional WebSocket Stream (`GET /ws`)

Connect to `ws://127.0.0.1:7742/ws?token=dev-secret` and subscribe to live channels:

```json
{
  "type": "subscribe",
  "jobId": "job_01J...",
  "channels": ["lifecycle", "safety", "telemetry", "exchanges"],
  "exchangeMode": "metrics_only"
}
```

Issue instant control commands over the same WebSocket without opening another HTTP request:

```json
{
  "type": "command",
  "id": "cmd-1",
  "method": "jobs.pause",
  "params": { "jobId": "job_01J..." }
}
```
