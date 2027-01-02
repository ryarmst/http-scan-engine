# Safe-Scan Health Monitor, Metrics & Retention

This document specifies:
1. The **Safe-Scan Health Monitor & Circuit Breaker** that keeps automated scans non-disruptive and controllable in real time.
2. The **Per-Exchange Metrics Schema** emitted by `http-engine` for downstream analyzers and UI tables.
3. The **Bounded Retention Policy** for high-volume scans (10k–1M+ exchanges).

---

## 1. Safe-Scan Health Monitor & Circuit Breaker

Automated scans can inadvertently overload an application server, trip rate limiters/WAFs, or waste thousands of requests after a session expires. The Health Monitor runs inline inside `engine-client`'s job scheduler with minimal overhead.

### 1.1 State Machine

```text
                ┌──────────────────┐
                │   Calibrating    │  (Collect first N baseline samples;
                └────────┬─────────┘   skip drift checks until min_samples met)
                         │ baseline established
                         ▼
                ┌──────────────────┐
      ┌────────►│      Closed      │  (Normal dispatch at configured RPS/concurrency)
      │         └────┬────────┬────┘
      │              │        │
  recovery /    soft breach  hard breach (or manual/trigger pause)
  resume             │        │
      │              ▼        │
      │    ┌────────────────┐ │
      ├────┤   Throttled    ├─┤  (Step down RPS & concurrency by backoff factor,
      │    └────────────────┘ │   e.g. 50% -> 25%; monitor recovery window)
      │                       ▼
      │             ┌──────────────────┐
      └─────────────┤   Open (Paused)  │  (New dispatch halted; in-flight drained;
      manual resume └────────┬─────────┘   WS `safety_alert` emitted; optional
      or probe OK            │             canary probe checks recovery)
                             ▼ (if max_pauses exceeded or action == Abort)
                    ┌──────────────────┐
                    │     Aborted      │
                    └──────────────────┘
```

### 1.2 Monitored Signals & Rules

| Monitor | Metric Tracked | Default Safe Threshold | Behavior |
| :--- | :--- | :--- | :--- |
| **Latency Drift (Per-Endpoint)** | Rolling window `p50` / `p95` TTFB vs. calibrated baseline keyed by `baseline_key` (e.g. `attribution.interaction_id` or method+path template). Requests with `exclude_from_drift: true` are skipped; requests with `expected_delay` are compared against `baseline + expected_delay`. | Soft: `2.0x` baseline (and `> +150ms`) → **Throttle**.<br>Hard: `3.5x` baseline (and `> +500ms`) over `>= 20` samples → **Pause**. | Catches server saturation and DB lock contention without mixing fast and slow endpoints or tripping on intentional time-delay checks (e.g., `SLEEP(5)`). |
| **Transport / Timeout Spikes** | Consecutive connection resets/timeouts or rolling failure rate | `>= 10` consecutive errors OR `> 15%` error rate in last 50 requests → **Pause**. | Prevents hammering an unreachable or rebooting target. |
| **5xx Server Errors** | Rolling `5xx` ratio (distinguished from expected baseline 5xx if any) | `> 20%` `5xx` in last 50 requests (unless explicitly exempted by check type) → **Throttle** then **Pause**. | Detects server instability / crash loops. |
| **Rate-Limit (`429` / `Retry-After`) & Engine-Wide Budgets** | HTTP `429` count + `Retry-After` header parsing, plus **engine-wide keyed `RateBudget`s** spanning concurrent jobs (keyed by `Host`, `SessionSlot`, `Global`, or custom key — seeded from WASMS `Control.rateLimits`). | On `429`: respect `Retry-After` cooldown or step down RPS; `>= 5` `429`s in 30s → **Throttle / Pause**. | Prevents multiple concurrent jobs from collectively exceeding a host or per-user rate limit. |
| **Session Expiry Verification** | Slot `suspect_expired` `Criterion` + single-flight `verify_session` check | Only pauses the specific **`SessionSlot`** if `verify_session` fails (or if no verifier is configured). | Prevents expected `401`/`403` authorization denials from falsely pausing an authorization-matrix scan. |
| **Custom `blockSignature` Triggers** | Unified WASMS `Criterion` (`simple`, `regex`, `jsonpath`, `xpath`) | Configurable per rule: `TagOnly`, `PinEvidence`, `Throttle`, `Pause`, `Abort`. | Supports HTTP 200 GraphQL/JSON WAF denials as well as status/header blocks. |
| **Scope Allowlist, Excludes & Safety Classes** | `scope_allowlist` (required match when non-empty) + `scope_excludes` + `SafetyClass` ceiling (`max_safety_class`). | Any out-of-scope URL or request above `max_safety_class` → **Refused before socket write**. | Defense-in-depth enforcement of WASMS ADR 0017 (`TargetScope` + `Interaction.safety`). |

### 1.3 Pause, In-Flight & Retry Semantics

To avoid ambiguity or duplicate/corrupted results during pauses:
- **User Pause or Health-Monitor Pause (Latency Drift / Error / 5xx / WAF):** New dispatch halts immediately. Requests already in flight drain to completion and are recorded normally into the `ExchangeSink`. The triggering exchange is recorded normally and tagged with its `TriggerHit`.
- **Session-Slot Auth-Expiry Pause:** Only the affected `SessionSlot`'s queue pauses (other slots keep running). Single-flight verification (`verify_session`) runs once. If confirmed expired:
  - The triggering exchange is **held (not recorded as a normal scan result)** and re-queued onto the slot once `update_session_slot` completes (up to `max_auth_retries`, emitting an audit `slot_retry` event).
  - Any other concurrent in-flight requests on that *same* slot that return an expiry signature while the slot is refreshing are likewise held and re-queued once rather than polluting the Analyzer with false failures.

### 1.4 Rust Configuration Model (`SafetyPolicy` & `RateBudget`)

```rust
/// Engine-wide keyed rate budget shared across all concurrent jobs (mirrors WASMS Control.rateLimits).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RateBudget {
    pub key: RateBudgetKey,                    // Host(String) | SessionSlot(String) | Global | Custom(String)
    pub max_requests: u32,
    pub window: Duration,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SafetyPolicy {
    pub enabled: bool,
    pub baseline_samples: usize,               // e.g. 20 per baseline_key
    pub window_size: usize,                    // e.g. 50 per baseline_key
    pub latency_drift: Option<LatencyDriftRule>,
    pub max_error_rate: Option<f32>,           // e.g. 0.15
    pub max_consecutive_errors: Option<usize>, // e.g. 10
    pub max_5xx_rate: Option<f32>,             // e.g. 0.20
    pub respect_retry_after: bool,
    pub max_429_in_window: Option<usize>,
    /// Optional lightweight benign request (e.g., GET /health) used while paused
    /// to verify target recovery before allowing auto-resume.
    pub recovery_probe: Option<RecoveryProbeConfig>,
    pub throttle_backoff_factor: f32,          // e.g. 0.5
    pub min_rps_floor: f64,                    // e.g. 1.0
    /// Hard pre-send scope allowlist (when non-empty, URL must match at least one pattern; checked on every redirect hop).
    pub scope_allowlist: Vec<String>,
    /// Hard pre-send scope excludes (checked on every request and every redirect hop).
    pub scope_excludes: Vec<String>,
    /// Defense-in-depth ceiling (refuses any RequestPlan whose `safety_class` exceeds this).
    pub max_safety_class: SafetyClass,         // Default: StateChanging (or Safe for passive/strict runs)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LatencyDriftRule {
    pub throttle_multiplier: f64,              // e.g. 2.0
    pub pause_multiplier: f64,                 // e.g. 3.5
    pub min_absolute_increase_ms: u64,         // e.g. 200ms floor against low-latency noise
    pub metric: LatencyStat,                   // P50 | P95 | Ewma
}
```

### What the Scope Check Looks At

The engine compares the patterns with the address it connects to, followed by the path of the request line. If the request line holds a full URL, its host doesn't count. The check holds for everything a job sends: requests, templates, batches, pinned connections, flow steps, scripts, session checks and every redirect hop. WebSocket connections and single sends are held to the limit that the engine was built with.

The patterns see an address as it is written. The engine doesn't decode paths, so `/%61dmin` doesn't match an exclusion of `/admin`. A client that has rules about paths can get the finished requests of a job from `jobs.expand` and check them before it starts the job.

A redirect that would leave the scope isn't followed. The job keeps the response, and `metrics.redirect_refused` says why. After a redirect to another host, the engine sends only `Accept`, `Accept-Encoding`, `Accept-Language` and `User-Agent`, unless `preserve_auth_cross_origin` is set. `307` and `308` repeat the method and the body. Other redirects become a `GET`.

### Payloads and Sessions

The engine puts the session into a request first, then the payloads, then the derived fields, so a payload can replace or change a token. The answer to such a request says nothing about the real session. If it matches `suspect_expired`, the engine runs `verify_session` with the unchanged session before it pauses the slot, and it ignores cookies that the answer sets. A job that changes a session value and has `suspect_expired` but no `verify_session` is refused.

The cookies are those for the address that the request ends up with, also if a payload changes the path. With `RedirectPolicy::Follow`, a slot only sees the last response, so it misses cookies that a redirect sets. A job that needs them shouldn't follow redirects. The engine has no list of public suffixes, so `shop.co.uk` can set a cookie for all of `.co.uk`. It is still sent only to hosts that the job may connect to.

### Settings of a Job

`execution` applies to everything a job sends, including scripts, pinned connections and session checks. A setting of the request itself comes first.

### Request Limit of a Job

`JobSnapshot.sent` counts every request where it goes out:

- each attempt of a request. One that is sent again after its session was renewed counts again.
- `verify_session` checks
- redirects that the engine follows
- requests that it sends twice because a [reused connection](#reused-connections) closed, or because an HTTP/2 server refused the stream
- each request of a gate or batch, and each on a connection that a flow or a program opened

It includes requests whose connection failed, but not those that the engine refuses by itself, such as an HTTP/3 request to an `http` address. After a restart of the daemon, `sent` of an interrupted job is at least what its records show, because requests without a record may be missing.

`execution.max_requests` sets how many requests a job may send. The first one beyond that isn't sent, and the job ends as `aborted`, with the source `limit:max_requests` in `pause_reason`. A job that needs exactly as many as it may send completes. At the limit:

- A request that wasn't sent has no record. Neither has one that couldn't be sent a second time.
- If a redirect isn't followed, the answer before it is stored, with the reason in `redirect_refused`.
- If a `verify_session` check can't be sent, the answer that needed it isn't stored, because it may only say that the session had ended.
- The requests of a last-byte, single-packet or HTTP/3 gate go out together or not at all. `concurrent` and `paced` gates send what is left.

### Reused Connections

The engine keeps connections open and reuses them. Before it reuses an idle HTTP/1.1 connection, it checks that the server hasn't closed it and that no unread data is waiting. Otherwise it opens a new one. TLS messages without data, such as session tickets, don't count.

A connection can still close after a request was sent on it. What happens then depends on whether the server may have processed the request:

| Case | Result |
| :--- | :--- |
| Nothing was sent, or an HTTP/2 server refused the stream (`GOAWAY` or `REFUSED_STREAM`) | The request is sent on another connection, whatever its method. |
| The server may have processed it, and it is a `GET`, `HEAD` or `OPTIONS` without a body and with the safety class `safe` | It is sent once more, and the record has `resent: true`, also if it was redirected afterwards. |
| The server may have processed it, and it is any other request, including every raw one | It isn't sent again. The record has an `error_kind` such as `connection_closed`. |

This applies to single sends and to jobs. Pinned connections and synchronized batches never send a request again.

---

## 2. Per-Exchange Metrics Schema (`ExchangeMetrics`)

Computing rich, split metrics *once* as bytes stream off the socket gives downstream Analyzers and UIs instant sorting, filtering, and clustering without re-parsing raw HTTP bodies.

```rust
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExchangeMetrics {
    // --- Protocol & Status ---
    pub status_code: Option<u16>,
    pub protocol: Protocol,
    pub connection_reused: bool,
    pub redirect_location: Option<String>,
    pub redirect_refused: Option<String>,     // Why a redirect was not followed, although it was asked for
    pub content_type: Option<String>,          // Normalized media type (e.g. "application/json")
    pub content_encoding: Option<String>,      // e.g. "gzip", "br", "zstd"

    // --- Split High-Resolution Timings ---
    pub timings: TimingReport,

    // --- Split Sizes (Wire vs. Decoded) ---
    pub request_wire_bytes: u64,               // Exact bytes written on wire (headers + body)
    pub request_body_bytes: u64,
    pub response_wire_bytes: u64,              // Exact raw bytes read (status + headers + encoded body)
    pub response_header_bytes: u64,
    pub response_body_wire_bytes: u64,         // Compressed/chunked wire body size
    pub response_body_decoded_bytes: u64,      // Decompressed body size (computed streaming even if truncated)

    // --- Text & Structure Counters (computed streaming over decoded body) ---
    pub response_header_count: u16,
    pub response_line_count: u64,
    pub response_word_count: u64,
    pub response_char_count: u64,

    // --- Fast Fingerprints for Downstream Clustering / Anomaly Detection ---
    /// SHA-256 of the full decoded response body (even if stored body was truncated).
    pub body_sha256: [u8; 32],
    /// 64-bit locality-sensitive SimHash over tokenized decoded body (enables fast near-duplicate grouping).
    pub body_simhash: u64,
    /// Hash of ordered response header names (catches added/missing headers like Set-Cookie, X-Debug, etc.).
    pub header_names_hash: u64,
    /// Structural JSON key-shape hash (if JSON) or HTML tag-skeleton hash (if HTML), None otherwise.
    pub structure_hash: Option<u64>,

    // --- Wire Integrity ---
    pub anomaly_count: u16,                    // Count of non-fatal RFC ParseAnomalies
    pub body_truncated: bool,                  // True if stored body hit RetentionPolicy cap
}
```

### Split Timing Breakdown (`TimingReport`)

Every duration is measured from a monotonic clock (`std::time::Instant`) wrapped at the transport layer (`InstrumentedStream`):

```rust
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TimingReport {
    /// Wall-clock UTC start timestamp (for HAR 1.2 & cross-system logs).
    pub started_at_utc: DateTime<Utc>,
    /// Monotonic nanosecond offsets relative to engine epoch (for exact intra-batch spread math).
    pub write_started_mono_ns: u64,
    pub last_byte_sent_mono_ns: u64,
    pub first_byte_recv_mono_ns: Option<u64>,
    pub completed_mono_ns: u64,

    // --- Stage Durations ---
    pub queue_wait: Duration,                  // Time waiting on semaphore/rate-limiter/gate
    pub dns: Option<Duration>,                 // None if IP pinned or connection reused
    pub tcp_connect: Option<Duration>,         // None if connection reused
    pub tls_handshake: Option<Duration>,       // None if plaintext or reused
    pub send: Duration,                        // write_started -> last_byte_sent
    /// Time to First Byte: last_byte_sent -> first_byte_received (critical for timing attacks).
    pub ttfb: Option<Duration>,
    /// Server header completion: first_byte_received -> end of headers.
    pub headers_read: Option<Duration>,
    /// Body transfer duration: end of headers -> final byte received.
    pub body_read: Option<Duration>,
    pub total: Duration,
}
```

---

## 3. Bounded Retention Policy (`RetentionPolicy`)

Mirroring **WASMS ADR 0006** so high-volume scans never exhaust memory or disk while preserving exact hashes and pinned evidence:

```rust
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RetentionPolicy {
    /// Always keep full ExchangeMetrics + headers; cap stored request/response bodies at this limit.
    pub max_request_body_bytes: usize,         // Default: 256 KiB
    pub max_response_body_bytes: usize,        // Default: 256 KiB
    /// Hard streaming decompression cap to protect against gzip/brotli/zstd decompression bombs.
    /// Exceeding this halts decompression cleanly and records `ParseAnomaly::DecompressionLimitExceeded`.
    pub max_decoded_body_bytes: usize,         // Default: 16 MiB
    /// Drop response bodies of media, fonts and archives. SVG and `application/octet-stream` are kept.
    pub omit_binary_bodies: bool,              // Default: true
    /// Store verbatim wire bytes only when requested or when a TriggerRule matches.
    pub store_raw_wire: RawWireRetention,      // Never | MatchedOnly | Always
    /// Never truncate or drop bodies of exchanges that hit any trigger.
    pub preserve_pinned_full: bool,            // Default: true
    /// Keep of a request only its method, its path without the query, and the names of its headers.
    pub omit_request_secrets: bool,            // Default: false
}
```

The policy applies only to the stored record. **Triggers, extractors, hashes, sizes and counts use the whole body.** Triggers, extractors and `structure_hash` get at most `max_decoded_body_bytes` of it. Each request in progress can need that much memory, so lower the limit for jobs with high concurrency against large downloads.

A request's own `max_response_body_bytes`, `max_decoded_body_bytes` and `capture_raw_wire` go before the policy. The cap on request bodies doesn't apply to raw requests, which are kept as they were sent. Triggers aren't checked for requests that are released together or sent on a pinned connection, so those are cut like any other.

`omit_request_secrets` is for requests that contain passwords, such as those that sign a user in. It goes before everything else here, `capture_raw_wire` and `preserve_pinned_full` included. The values of `Host` and `Content-Type` stay. The response is stored as usual, and usually holds the new session.

A body is cut up to three bytes earlier if the limit would split a UTF-8 character. A record that was cut says so in `body_truncated` or `request_body_truncated`. The HAR export lists it in `truncated`, with the original size and hash.
