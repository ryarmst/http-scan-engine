# Rust Library API Specification

The Rust API is designed around **progressive disclosure**:
- **Level 1 (Simple Defaults):** One-liner requests and straightforward templated scans (ergonomics similar to Burp Montoya's `HttpRequest` + `RequestOptions`).
- **Level 2 (Structured Control):** Connection pinning, insertion points, custom protocol/TLS profiles, declarative `ScanJobSpec`s, safety policies, and pluggable `ExchangeSink`s.
- **Level 3 (Raw Wire Escape Hatches):** Exact byte streams, non-RFC headers/request lines, custom HTTP/2 frame lists, manual socket write/pause/flush, and synchronized gates (last-byte sync, H2 single-packet release).

---

## 1. Core Types (`engine-core`)

### 1.1 Target & Connection Addressing

Routing metadata is decoupled from HTTP headers so callers can override DNS, SNI, or `Host`/`:authority` independently.

```rust
use std::net::SocketAddr;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Scheme {
    Http,
    Https,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    Http1_0,
    Http1_1,
    Http2,
    Http3, // Placeholder
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum ProtocolPreference {
    /// Negotiate via ALPN (prefer H2 over H1.1; H3 opt-in once implemented).
    #[default]
    Auto,
    Http1Only,
    Http2Only,
    /// Clear-text HTTP/2 with prior knowledge (h2c).
    Http2PriorKnowledge,
    /// Placeholder for future QUIC/HTTP/3 implementation.
    Http3Only,
}

#[derive(Clone, Debug)]
pub struct Target {
    pub scheme: Scheme,
    pub host: String,
    pub port: u16,
    /// Pin TCP/UDP destination IP without altering Host or SNI.
    pub resolve_override: Option<SocketAddr>,
    /// Override TLS SNI independently of `host` and `Host` header.
    pub sni_override: Option<String>,
    pub protocol: ProtocolPreference,
}

impl Target {
    pub fn from_url(url: &str) -> Result<(Self, Bytes), EngineError>;
    pub fn https(host: impl Into<String>, port: u16) -> Self;
    pub fn http(host: impl Into<String>, port: u16) -> Self;
}
```

### 1.2 Non-Lossy Request & Response Model

Inspired by Montoya's immutable builder style (`.with_header(...)`, `.with_body(...)`), backed by raw `Bytes` rather than validating `http::HeaderName` / `http::Uri`.

```rust
use bytes::Bytes;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawHeader {
    pub name: Bytes,
    pub value: Bytes,
}

/// Controls which automatic RFC fixups are applied during wire serialization.
/// Defaults to safe/standard fixups for `Structured` requests; always bypassed for `RawBytes`/`RawFrames`.
#[derive(Clone, Debug)]
pub struct FixupPolicy {
    pub update_content_length: bool,   // default: true
    pub inject_host_if_missing: bool,  // default: true
    pub normalize_crlf: bool,          // default: true
    pub h2_lowercase_headers: bool,    // default: true (set false for non-RFC H2 tests)
}

impl FixupPolicy {
    pub fn standard() -> Self;
    /// Disable every automatic mutation — emit structured fields verbatim.
    pub fn verbatim() -> Self;
}

#[derive(Clone, Debug)]
pub enum WireRequest {
    /// Ergonomic structured representation preserving exact byte order, casing, and duplicates.
    Structured {
        method: Bytes,
        target: Bytes,                 // e.g. b"/api/v1/orders?id=1", b"http://...", or raw non-RFC
        version: Bytes,                // e.g. b"HTTP/1.1" (ignored on H2/H3)
        headers: Vec<RawHeader>,
        body: Bytes,
        fixups: FixupPolicy,
    },
    /// Verbatim HTTP/1.x bytes sent directly on the wire.
    RawBytes(Bytes),
    /// Explicit frame sequence for low-level HTTP/2 (or future HTTP/3) framing control.
    RawFrames(Vec<RawFrame>),
}

/// Ergonomic immutable builders (Montoya-style).
impl WireRequest {
    pub fn get(target: impl Into<Bytes>) -> Self;
    pub fn post(target: impl Into<Bytes>) -> Self;
    pub fn method(method: impl Into<Bytes>, target: impl Into<Bytes>) -> Self;
    pub fn raw(bytes: impl Into<Bytes>) -> Self;
    pub fn frames(frames: Vec<RawFrame>) -> Self;

    pub fn with_header(self, name: impl Into<Bytes>, value: impl Into<Bytes>) -> Self;
    pub fn with_replaced_header(self, name: impl Into<Bytes>, value: impl Into<Bytes>) -> Self;
    pub fn without_header(self, name: &[u8]) -> Self;
    pub fn with_body(self, body: impl Into<Bytes>) -> Self;
    pub fn with_fixups(self, fixups: FixupPolicy) -> Self;

    /// Serialize to exact HTTP/1.x wire bytes (useful for inspection or raw editing).
    pub fn to_h1_bytes(&self, target: &Target) -> Result<Bytes, EngineError>;
}
```

#### Raw HTTP/2 Frame Model (`RawFrame`)

```rust
#[derive(Clone, Debug)]
pub struct RawFrame {
    pub frame_type: u8,                // 0x0 DATA, 0x1 HEADERS, ..., or arbitrary custom byte
    pub flags: u8,                     // END_STREAM (0x1), END_HEADERS (0x4), etc.
    pub stream_id: u32,                // 0 = connection-level; None/auto-assigned via StreamId::Auto
    pub payload: RawFramePayload,
}

#[derive(Clone, Debug)]
pub enum RawFramePayload {
    /// Raw opaque frame payload bytes (allows malformed frames of any type).
    Opaque(Bytes),
    /// Structured HPACK header list encoded with explicit compression/indexing policy.
    Headers {
        fields: Vec<HpackField>,
        encoding: HpackEncodingPolicy,
    },
    /// Typed convenience variants for common frames.
    Data(Bytes),
    Settings(Vec<(u16, u32)>),
    WindowUpdate(u32),
    Ping([u8; 8]),
    RstStream(u32),
    GoAway { last_stream_id: u32, error_code: u32, debug_data: Bytes },
}
```

### 1.3 Chained Insertion Points & Operations (Montoya + WASMS Aligned)

Insertion points decouple *where* and *how* a payload is injected from *what* payloads are generated. Rather than single-level replace-only slots, an `InsertionPoint` models a **chain of locator steps** that can traverse nested encodings (e.g., `CookieValue("session") -> Decode(Base64Url) -> JsonPointer("/user/role")`, then re-encode outward), supports XML/SOAP and GraphQL locations, and supports multiple mutation operations.

```rust
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct InsertionPoint {
    pub id: String,
    /// Ordered traversal path; each step may decode a nested layer and re-encode outward on write.
    pub path: Vec<LocatorStep>,
    /// How the payload modifies the targeted node (default: Replace).
    pub operation: InsertionOp,
    /// Optional encoding transforms applied to the raw payload bytes before insertion.
    pub encoding: Vec<EncodingStep>,
    /// Optional provenance link (e.g. WASMS parameter name).
    pub parameter_name: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum LocatorStep {
    /// Exact byte range in a raw or serialized request (like Burp Intruder §markers§).
    ByteSpan { start: usize, end: usize },
    /// Named placeholder token in target/headers/body (e.g. "{{id}}").
    Marker(String),
    /// Structured HTTP locations matching WASMS parameter modeling.
    PathSegment { name: String },
    QueryParam { name: String, occurrence: Option<usize> },
    HeaderValue { name: Bytes, occurrence: Option<usize> },
    HeaderName { occurrence: usize },
    CookieValue { name: String },
    JsonPointer(String),                      // e.g. "/items/0/sku"
    FormField { name: String },
    MultipartField { name: String, part: MultipartTarget, occurrence: Option<usize> }, // value, filename, content_type or name
    /// Protocol-specific structured locators (SOAP/XML & GraphQL).
    XmlElementPath(String),                   // e.g. "soap-body/GetInvoice/invoiceNumber" or "soap-header/Auth/Token"
    GraphQlVariable(String),                  // Variable inside GraphQL JSON `variables`
    GraphQlInlineArg { path: String },        // Inline argument inside GraphQL document AST
    /// Delimited list item (e.g. comma-separated scopes/IDs).
    DelimitedItem { delimiter: String, index: usize },
    /// Decode a nested layer (re-encoded automatically on the way back out).
    DecodeLayer(LayerCodec),
    /// Custom regex capture group in target, header, or body.
    RegexGroup { scope: LocatorScope, pattern: String, group: usize },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum LayerCodec {
    Base64,
    Base64Url,
    UrlEncoded,
    JsonString,
    /// Decode JWT payload or header JSON object (preserves or strips signature per policy).
    JwtPart { part: JwtPart, re_sign: Option<String> },
    FormUrlEncoded,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum InsertionOp {
    Replace,
    Append,
    Prepend,
    Delete,
    /// Parameter pollution: keep original parameter and append a duplicate with payload.
    Duplicate,
    /// Mutate the parameter/header/key name instead of its value.
    InjectName,
    /// Type-aware JSON mutation: insert quoted JSON string vs. raw unquoted JSON token.
    Json { mode: JsonValueMode },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum JsonValueMode {
    AsString,
    RawLiteral,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum EncodingStep {
    None,
    UrlEncode,
    UrlEncodeAll,
    JsonStringEscape,
    XmlEscape,
    Base64,
    Base64Url,
}

impl WireRequest {
    /// Produce a new `WireRequest` with payloads applied to one or more insertion points.
    pub fn apply_insertions(
        &self,
        insertions: &[(&InsertionPoint, &[u8])],
    ) -> Result<Self, EngineError>;
}
```

### 1.4 Deterministic Per-Request Materialization Pipeline & Derived Fields

Every request emitted by a job (`Templated`, `MultiTemplated`, `Flow`, or `Batched`) passes through one fixed, deterministic pipeline:

```text
Base WireRequest
  ─► 1. Apply SessionSlot placements + slot CookieJar
  ─► 2. Apply InsertionPoints (locator chain + operation + encodings)
  ─► 3. Evaluate DerivedFields in order (has access to post-insertion $request.body/headers/target + $slot/$run vars)
  ─► 4. Apply FixupPolicy (Content-Length, Host, CRLF, H2 lowercase — unless verbatim)
  ─► 5. Enforce Scope Allowlist / Excludes & SafetyClass ceiling
  ─► 6. Wire Serialize & Send
```

```rust
/// Declarative per-request value computed AFTER payload insertion (e.g., request HMAC signing,
/// fresh timestamps, UUIDs, unique emails, PKCE challenges). Mirrors WASMS `computed` / `generated`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DerivedField {
    pub target: InsertionPoint,               // Where to place the computed value
    pub function: DerivedFunction,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum DerivedFunction {
    NowUnixSeconds,
    NowIso8601,
    UuidV4,
    RandomHex { bytes: usize },
    UniqueEmail { domain: String },
    Sha256 { input_expr: String },            // e.g. "$request.body" or "$run.verifier"
    HmacSha256 { key_expr: String, message_expr: String, output: DigestFormat },
    PkceS256 { verifier_expr: String },
    Template(String),                         // e.g. "Bearer {$slot.accessToken}"
}
```

### 1.5 Typed Attribution, Safety Classes & Unified Criteria

```rust
/// WASMS ADR 0017 safety classification enforced by the engine as defense-in-depth.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum SafetyClass {
    Safe = 0,
    StateChanging = 1,
    Destructive = 2,
    ExternalSideEffect = 3,
}

/// First-class typed provenance carried untouched from RequestPlan → ExchangeRecord → Sinks & HAR export.
/// Eliminates spelling drift in free-form tag maps while keeping WASMS graph parsing outside the engine.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Attribution {
    pub interaction_id: Option<String>,
    pub base_observation_id: Option<String>,
    pub state_id: Option<String>,
    pub context_ids: Vec<String>,
    pub parameter_name: Option<String>,
    pub test_case_id: Option<String>,
    pub payload_set_id: Option<String>,       // e.g. "sha256:..."
    pub payload_index: Option<u64>,
    pub payload_hash: Option<String>,
    pub is_baseline: bool,
    pub run_id: Option<String>,
    pub step_id: Option<String>,
    pub extra: BTreeMap<String, String>,
}

/// Unified assertion grammar matching WASMS Criteria (`simple`, `regex`, `jsonpath`, `xpath`).
/// Shared across TriggerRules, SessionSlot verification, and FlowSpec transitions.
/// Unsupported expressions fail fast at job validation time rather than being silently dropped.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Criterion {
    pub kind: CriterionKind,                  // Simple (default) | Regex | JsonPath | XPath
    pub context: Option<String>,              // e.g. "$response.body", "$response.header.Location", "$vars.csrf"
    pub condition: String,                    // e.g. "$statusCode == 200", "$.errors[0].extensions.code == 'FORBIDDEN'"
}
```

### 1.6 Request Options, Fingerprints & Exchange Output

```rust
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequestOptions {
    pub protocol: Option<ProtocolPreference>,
    pub timeouts: TimeoutConfig,
    pub redirects: RedirectPolicy,             // Default: FollowNone; every hop checks scope allowlist/excludes
    pub tls_profile: Option<TlsProfile>,
    pub client_fingerprint: Option<ClientFingerprintProfile>,
    pub proxy: Option<ProxyConfig>,
    pub socket_opts: SocketOptions,            // TCP_NODELAY, TCP_CORK, bind_addr, SO_SNDBUF
    pub capture_raw_wire: bool,                // Store exact transmitted/received wire bytes
    pub max_response_body_bytes: Option<usize>,// Cap stored body memory; still hashes full stream
    pub max_decoded_body_bytes: Option<usize>, // Decompression-bomb cap (default: 16 MiB)
    /// Named SessionSlot to apply (when running inside a job).
    pub session_slot: Option<String>,
    /// Defense-in-depth safety class (refused if above job/engine max_safety_class).
    pub safety_class: SafetyClass,
    /// Key used by the Health Monitor for per-endpoint latency baselines (defaults to attribution.interaction_id or target+method+path).
    pub baseline_key: Option<String>,
    /// For intentional time-delay checks (e.g., 5s delay probes): exempt or adjust against latency-drift pause.
    pub expected_delay: Option<Duration>,
    pub exclude_from_drift: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RequestPlan {
    pub target: Target,
    pub request: WireRequest,
    pub derived_fields: Vec<DerivedField>,
    pub options: RequestOptions,
    pub attribution: Attribution,
}

/// Complete, self-contained result of a single HTTP exchange (analogous to Montoya HttpRequestResponse
/// enriched with exact wire metadata, split metrics, typed attribution, and anomalies).
#[derive(Clone, Debug)]
pub struct ExchangeRecord {
    pub exchange_id: ExchangeId,               // ULID
    pub job_id: Option<JobId>,
    pub batch_id: Option<BatchId>,
    pub session_slot: Option<String>,
    pub sequence: u64,
    pub attribution: Attribution,
    pub applied_payloads: Vec<AppliedPayload>, // InsertionPoint id + payload bytes used

    pub target: Target,
    pub request: SentRequest,                  // Structured + optional raw wire bytes + SHA-256
    pub response: Option<WireResponse>,        // None on transport/timeout error
    pub error: Option<ExchangeError>,
    pub resent: bool,                          // Sent twice, see "Reused connections" in safety-and-metrics.md

    pub connection: ConnectionMetadata,        // conn_id, reused, protocol, remote_ip, tls_info, stream_id
    pub metrics: ExchangeMetrics,              // Full split timing + size + structural fingerprint metrics
    pub trigger_hits: Vec<TriggerHit>,         // Any inline matchers / safety rules that fired
}
```

*(See [Safety Monitor & Metrics](safety-and-metrics.md) for the exact `ExchangeMetrics` and `TimingReport` fields.)*

---

## 2. Core Execution Traits (`engine-client`)

### 2.1 Primary `HttpEngine` Interface

```rust
#[async_trait]
pub trait HttpEngine: Send + Sync {
    /// Simple default: execute a single request using pooled connections.
    async fn send(&self, plan: RequestPlan) -> Result<ExchangeRecord, EngineError>;

    /// Convenience shortcut for simple URL requests with default options.
    async fn get(&self, url: &str) -> Result<ExchangeRecord, EngineError>;

    /// Acquire a dedicated, pinned connection for ordered sequences, pipelining,
    /// protocol upgrades (WebSocket/h2c), or raw socket write/pause/flush.
    async fn connect(
        &self,
        target: &Target,
        opts: ConnectOptions,
    ) -> Result<Box<dyn PinnedConnection>, EngineError>;

    /// Create a synchronized request batch (Turbo Intruder-style Gate) supporting
    /// HTTP/1.1 last-byte sync, HTTP/2 single-packet release, and paced timing tests.
    fn batch(&self, strategy: SyncStrategy) -> Box<dyn RequestBatch>;

    /// Start an asynchronous, monitorable high-volume scan job with safe-scan guardrails,
    /// pluggable ExchangeSink output, and real-time pause/resume/throttle control.
    async fn start_job(
        &self,
        spec: ScanJobSpec,
        sink: Arc<dyn ExchangeSink>,
    ) -> Result<JobHandle, EngineError>;

    /// Run a native Rust programmatic scan (`ScanProgram`) inside a managed job context,
    /// inheriting the Safe-Scan Health Monitor, rate limiter, scope guardrails, and ExchangeSink.
    async fn start_program(
        &self,
        meta: JobMetadata,
        policy: JobRuntimePolicy,
        program: Arc<dyn ScanProgram>,
        sink: Arc<dyn ExchangeSink>,
    ) -> Result<JobHandle, EngineError>;
}
```

### 2.2 Pinned Connection (Ordered Sequences & Raw Escape Hatch)

```rust
#[async_trait]
pub trait PinnedConnection: Send {
    fn id(&self) -> ConnectionId;
    fn protocol(&self) -> Protocol;
    fn metadata(&self) -> &ConnectionMetadata;

    /// Send a structured, raw, or frame-level request on this exact connection.
    async fn send(
        &mut self,
        req: WireRequest,
        opts: RequestOptions,
    ) -> Result<ExchangeRecord, EngineError>;

    /// Send multiple HTTP/1.1 requests back-to-back without waiting for responses (pipelining).
    async fn send_pipelined(
        &mut self,
        reqs: Vec<WireRequest>,
        opts: RequestOptions,
    ) -> Result<Vec<ExchangeRecord>, EngineError>;

    /// Low-level escape hatches for manual byte pacing, partial writes, or custom protocols.
    async fn write_raw(&mut self, bytes: &[u8]) -> Result<(), EngineError>;
    async fn flush(&mut self) -> Result<(), EngineError>;
    async fn read_raw(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize, EngineError>;
    async fn set_nodelay(&mut self, enabled: bool) -> Result<(), EngineError>;
    #[cfg(target_os = "linux")]
    async fn set_cork(&mut self, enabled: bool) -> Result<(), EngineError>;

    /// Upgrade handoff (e.g., after HTTP 101 Switching Protocols) for future `engine-ws` / h2c.
    async fn into_upgraded_stream(self: Box<Self>) -> Result<UpgradedStream, EngineError>;
}
```

### 2.3 Synchronized Batches / Gates (`RequestBatch`)

```rust
#[derive(Clone, Debug)]
pub enum SyncStrategy {
    /// Standard bounded concurrent execution (no wire-level holding).
    Concurrent { max_in_flight: usize },

    /// HTTP/1.1 Last-Byte Sync:
    /// Opens N sockets, sends all bytes except `tail_bytes`, awaits barrier, then flushes tails.
    Http1LastByteSync {
        tail_bytes: usize,             // Default: 1
        warmup_connections: bool,      // Pre-establish TCP+TLS before staging
        disable_nagle_on_flush: bool,  // Default: true
        inter_stage_delay: Duration,   // Optional pause after staging prefix before release
    },

    /// HTTP/2 Single-Packet Release:
    /// Multiplexes all requests over one H2 connection, withholding final closing frames,
    /// then emits all closing frames in a single contiguous TCP write.
    Http2SinglePacket {
        warm_ping: bool,               // Send PING before staging to prime TCP cwnd
        use_tcp_cork: bool,            // Bracket final write with TCP_CORK on Linux
        final_frame_split_bytes: usize,// Default: 1 byte held back for DATA; or HEADERS split
    },

    /// Placeholder for future HTTP/3 QUIC coalesced burst release.
    Http3Burst,

    /// Deterministic timing/pacing schedule (e.g., precise inter-request intervals or A/B interleaving).
    Paced {
        interval: Duration,
        jitter: Duration,
        interleave: bool,
    },
}

#[async_trait]
pub trait RequestBatch: Send {
    /// Queue a request into the gate; returns a stable item ID for correlating results.
    fn queue(&mut self, plan: RequestPlan) -> BatchItemId;

    /// Optional explicit staging step: opens connections and transmits prefix bytes/frames,
    /// pausing right before the synchronization barrier.
    async fn prepare(&mut self) -> Result<BatchPrepareReport, EngineError>;

    /// Release the gate and collect all exchanges + timing spread summary.
    /// (If `prepare()` was not called explicitly, `release()` runs prepare + release automatically.)
    async fn release(self: Box<Self>) -> Result<BatchResult, EngineError>;
}

#[derive(Clone, Debug)]
pub struct BatchResult {
    pub batch_id: BatchId,
    pub strategy: SyncStrategy,
    pub exchanges: Vec<ExchangeRecord>,
    /// Spread between earliest and latest `last_byte_sent_at` across all items.
    pub send_spread: Duration,
    /// Spread between earliest and latest `first_byte_received_at` across all items.
    pub ttfb_spread: Option<Duration>,
}
```

---

## 3. Declarative Scan Jobs (Versioned Scan IR), Session Slots & Sinks

### 3.1 `ScanJobSpec` (Compiled Scan IR v1)

`ScanJobSpec` is the versioned JSON schema (`scan-ir/v1`) emitted by the TypeScript WASMS → Scan IR compiler or constructed directly in Rust.

```rust
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanJobSpec {
    pub schema_version: String,                // "scan-ir/v1"
    pub job_id: Option<JobId>,
    pub name: String,
    pub metadata: BTreeMap<String, String>,

    /// Named multi-actor credential slots (e.g., "alice", "bob", "admin", "anon").
    /// Each slot has independent placements, cookie jar, TTL, and pause/refresh state.
    pub session_slots: Vec<SessionSlotSpec>,

    /// Reusable content-addressed or inline payload sets referenced by ID across templates.
    pub payload_sets: BTreeMap<String, PayloadSource>,

    /// How requests are produced (enumerated, single/multi-templated, batched, flow, or script).
    pub workload: WorkloadSpec,

    /// Transport, protocol, TLS/H2 fingerprint, proxy, and connection reuse settings.
    pub execution: ExecutionPolicy,

    /// Concurrency, RPS ceiling, jitter, and retry rules (complemented by engine-wide RateBudgets).
    pub rate: RatePolicy,

    /// Safe-Scan Health Monitor, scope allowlist/excludes, SafetyClass ceiling, and circuit breaker.
    pub safety: SafetyPolicy,

    /// Lightweight inline rules using unified WASMS Criteria (blockSignature, tagging, pinning).
    pub triggers: Vec<TriggerRule>,

    /// Controls body retention caps, decompression-bomb cap, and raw wire storage.
    pub retention: RetentionPolicy,
}

/// Per-actor live session container inside a job.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionSlotSpec {
    pub slot_id: String,                       // e.g. "customer-a", "admin"
    pub state_id: Option<String>,              // Optional provenance ref (e.g. WASMS stateRef)
    /// Credential placements into any request location (header, cookie, query, body, XML header).
    pub placements: Vec<SessionPlacement>,
    /// Each is sent only where a browser would send it (domain, path, Secure, expiry).
    pub cookies: Vec<SlotCookie>,
    /// Keep the cookies that responses on this slot set, change and delete.
    pub cookie_jar: bool,
    /// Use `SlotOwned` for connection-bound auth (e.g. NTLM/Kerberos).
    pub connection_affinity: SlotConnectionAffinity, // Pooled (default) | SlotOwned
    /// Optional proactive refresh window before TTL expiry.
    pub expires_after_secs: Option<u64>,
    pub refresh_margin_secs: Option<u64>,
    /// Response matcher indicating the session *may* have expired (e.g. status == 401).
    pub suspect_expired: Vec<Criterion>,
    /// Optional verification request (e.g. GET /me -> status == 200) run single-flight before
    /// pausing the slot, so expected 401/403 authorization denials never trigger false pauses!
    pub verify_session: Option<SessionVerifyCheck>,
    pub max_auth_retries: u8,                  // Default: 2
}

/// `origins` limits a placement to requests to these origins. Empty means all.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionPlacement {
    pub target: InsertionPoint,
    pub value: Bytes,
    pub origins: Vec<String>,
}

/// In JSON this is a cookie as Playwright writes it (`httpOnly`, `sameSite`, `expires` in seconds or -1).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SlotCookie {
    pub name: String,
    pub value: String,
    pub domain: String,                        // ".shop.example" also covers subdomains
    pub path: String,                          // Default: "/"
    pub expires: f64,                          // Default: -1
    pub http_only: bool,
    pub secure: bool,
    pub same_site: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionVerifyCheck {
    pub request: RequestPlan,
    pub valid_criteria: Vec<Criterion>,        // All must hold for the session to be considered alive
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BaselinePolicy {
    /// Send N unmodified base requests per (template, slot) before starting mutations.
    pub initial_samples: usize,                // Default: 1
    /// Periodically interleave an unmodified baseline request every N mutated requests.
    pub every_n_requests: Option<usize>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum PayloadSource {
    Inline { sha256: Option<String>, items: Vec<Bytes> },
    /// Content-addressed payload set uploaded via `payloads.put` (portable & reproducible).
    ContentAddressed { sha256: String },
    IntRange { start: i64, end: i64, step: i64 },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum WorkloadSpec {
    /// Explicit sequence of pre-built requests.
    Requests(Vec<RequestPlan>),
    /// Single base request + insertion points + combinator mode (Sniper / BatteringRam / Pitchfork / ClusterBomb).
    Templated {
        base: RequestPlan,
        insertion_points: Vec<InsertionPoint>,
        payload_set_refs: Vec<String>,
        attack_mode: CombinatorMode,
        baseline: Option<BaselinePolicy>,
    },
    /// Lazy multi-target workload sharing payload sets across many (Interaction × State) targets
    /// in a single job (e.g., 200 endpoints × 3 roles without pre-expanding into RAM).
    MultiTemplated {
        targets: Vec<TemplateTarget>,
        baseline: Option<BaselinePolicy>,
    },
    /// Repeated synchronized batches (with optional per-round setup/teardown).
    Batched {
        strategy: SyncStrategy,
        rounds: usize,
        round_delay: Duration,
        setup: Vec<FlowStep>,
        items: Vec<RequestPlan>,
        teardown: Vec<FlowStep>,
    },
    /// Ordered multi-step stateful flow with extractors, transforms, conditionals, mixed gates,
    /// per-step SessionSlots, optional payload iteration, and guaranteed teardown (see docs/workflows-and-scripting.md).
    Flow(FlowSpec),
    /// Sandboxed embedded script (Turbo Intruder-style, via optional `engine-script` runtime)
    /// executing against `ScanContext` (see docs/workflows-and-scripting.md).
    Script(ScriptSpec),
}
```

### 3.2 Real-Time Job Control (`JobHandle`)

```rust
pub struct JobHandle { /* ... */ }

impl JobHandle {
    pub fn id(&self) -> JobId;
    pub fn subscribe(&self) -> tokio::sync::broadcast::Receiver<EngineEvent>;
    pub async fn status(&self) -> JobSnapshot;

    /// Live runtime control (callable directly in Rust or via daemon WS/JSON-RPC).
    pub async fn pause(&self, reason: PauseReason) -> Result<(), EngineError>;
    pub async fn resume(&self) -> Result<(), EngineError>;
    pub async fn update_rate(&self, rate: RatePolicy) -> Result<(), EngineError>;
    /// Refresh a specific SessionSlot's placements/cookies (after Orchestrator runs login Workflow)
    /// and release any held/re-queued requests waiting on that slot.
    pub async fn update_session_slot(
        &self,
        slot_id: &str,
        update: SessionSlotUpdate,
        auto_resume_slot: bool,
    ) -> Result<(), EngineError>;
    /// What a slot holds now, also after the job has ended.
    pub async fn session_slot(&self, slot_id: &str) -> Result<SessionSlotState, EngineError>;
    pub async fn cancel(&self) -> Result<(), EngineError>;
    pub async fn wait(self) -> Result<JobSummary, EngineError>;
}
```

### 3.3 Pluggable Result Storage & Streaming (`ExchangeSink`)

```rust
#[async_trait]
pub trait ExchangeSink: Send + Sync {
    async fn on_exchange(&self, record: Arc<ExchangeRecord>) -> Result<(), SinkError>;
    async fn on_event(&self, event: &EngineEvent) -> Result<(), SinkError> { Ok(()) }
    async fn flush(&self) -> Result<(), SinkError> { Ok(()) }
}
```

Built-in sink implementations in `engine-client`:
- **`ChannelSink`** — streams `Arc<ExchangeRecord>` over Tokio `mpsc`/`broadcast` channels (feeds WebSocket subscribers and in-process analyzers).
- **`SqliteSink`** — batched WAL-mode SQLite writer storing indexed metrics columns (`status_code`, `ttfb_us`, `body_bytes`, `body_sha256`, `simhash`, `trigger_hits`) plus optional compressed/capped request & response blobs for fast sorting/filtering of 100k+ exchanges.
- **`JsonlSink`** — append-only newline-delimited JSON for CLI pipelines.
- **`HarSink`** — emits canonical HAR 1.2 entries directly compatible with WASMS `evidence/<sha256>.json`.
- **`FanoutSink`** — composes multiple sinks (e.g., live WebSocket stream + SQLite persistence simultaneously).

### 3.4 Middleware / Interceptors (`EngineHook`)

```rust
#[async_trait]
pub trait EngineHook: Send + Sync {
    async fn before_request(&self, ctx: &mut RequestContext) -> Result<(), EngineError> { Ok(()) }
    async fn on_wire_bytes(&self, _conn: ConnectionId, _dir: WireDirection, _bytes: &[u8]) {}
    async fn after_exchange(&self, _record: &ExchangeRecord) {}
}
```

---

## 4. Ergonomic Usage Examples

### Example A: Simple Request (Montoya-like Defaults)

```rust
let engine = HttpEngineBuilder::new().build()?;

let rec = engine.send(RequestPlan::new(
    Target::https("api.example.test", 443),
    WireRequest::get("/v1/orders/42")
        .with_header("Authorization", "Bearer tok_123")
        .with_header("Accept", "application/json"),
)).await?;

println!(
    "status={:?} ttfb={:?} bytes={} hash={}",
    rec.metrics.status_code,
    rec.metrics.timings.ttfb,
    rec.metrics.response_body_bytes,
    rec.metrics.body_sha256,
);
```

### Example B: Raw Non-RFC Request on a Pinned Connection

```rust
let mut conn = engine.connect(
    &Target::https("target.example.test", 443).with_protocol(ProtocolPreference::Http1Only),
    ConnectOptions::default(),
).await?;

let raw_req = WireRequest::raw(
    "POST /submit HTTP/1.1\r\nHost: target.example.test\r\nX-Custom-Order: 1\r\nContent-Length: 4\r\n\r\ntest"
);
let rec = conn.send(raw_req, RequestOptions::raw_capture()).await?;
```

### Example C: HTTP/2 Single-Packet Synchronized Gate

```rust
let mut gate = engine.batch(SyncStrategy::Http2SinglePacket {
    warm_ping: true,
    use_tcp_cork: true,
    final_frame_split_bytes: 1,
});

for i in 0..20 {
    gate.queue(
        RequestPlan::new(target.clone(), base_req.clone())
            .with_tag("slot", i.to_string()),
    );
}

gate.prepare().await?;
let result = gate.release().await?;
println!("20 streams released within {:?} send spread", result.send_spread);
```

### Example D: High-Volume Templated Job with Safe-Scan & Dual Sink

```rust
let spec = ScanJobSpec::builder("integer-boundary-check")
    .templated(base_plan, vec![order_id_insertion_point], vec![PayloadSource::inline(payloads)], CombinatorMode::Sniper)
    .rate(RatePolicy::rps(50).with_max_concurrency(16))
    .safety(SafetyPolicy::safe_default()) // Auto-pause on latency drift or 5xx/429 spikes
    .retention(RetentionPolicy::cap_bodies(256 * 1024))
    .build()?;

let sink = FanoutSink::new(vec![
    Arc::new(SqliteSink::open("scan-001.db")?),
    Arc::new(ChannelSink::new(live_tx)),
]);

let handle = engine.start_job(spec, Arc::new(sink)).await?;
let summary = handle.wait().await?;
```

Requests are built one at a time, so the memory that a job needs doesn't depend on how many it has. `start_job` counts them and tries every payload first, and refuses a job with more than `HttpEngineBuilder::with_max_job_requests` allows.
