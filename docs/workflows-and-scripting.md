# Multi-Step Flows & Programmatic Scripting

Simple request lists and single-request templates cannot handle many real-world testing scenarios:
- Fetching a fresh CSRF nonce, anti-forgery token, or short-lived ID from Step 1 and injecting a transformed version into Step 2.
- Creating a resource, running a synchronized HTTP/2 single-packet gate against it, checking resulting state, and tearing the resource down.
- Branching dynamically based on a response (following custom redirects, re-authenticating on `401`, skipping steps when a precondition fails, or doing adaptive binary search on a timing side-channel).

To keep simple cases simple while making arbitrarily complex cases possible, `http-engine` provides a **three-tier spectrum**, all executing through the exact same **`ScanContext`** so every request automatically inherits the **Safe-Scan Health Monitor**, **scope guardrails**, **rate/concurrency limits**, **TLS/H2 fingerprints**, **live WebSocket telemetry**, and **`ExchangeSink` recording**.

---

## 1. The Three Execution Tiers

| Tier | Mechanism | Best For | Serializable over JSON-RPC? |
| :--- | :--- | :--- | :--- |
| **Tier 1: Declarative Flows** | `WorkloadSpec::Flow` (`FlowSpec`) | 85–90% of multi-step scans: ordered steps, extractors (regex/JSON/header/cookie), value transforms, conditionals, loops, mixed single/pinned/gated steps, guaranteed `teardown`. Maps cleanly from **WASMS Workflows**. | Yes (pure JSON) |
| **Tier 2: Embedded Script Runtime** | `WorkloadSpec::Script` (`engine-script` crate) | Turbo Intruder-style custom scripts submitted from a Web UI or CLI without recompiling Rust (custom crypto/signing, adaptive logic, custom state machines, dynamic gate staging). | Yes (source + args) |
| **Tier 3: Native Rust / Remote Session** | `ScanProgram` trait (in-process Rust) or `sessions.*` (external WS/RPC driver) | Maximum-speed compiled Rust checks OR driving the engine interactively from external Python/TypeScript orchestrators & AI agents. | Remote sessions via WS/RPC |

---

## 2. Tier 1: Declarative Multi-Step Flows (`FlowSpec`)

A `FlowSpec` models an ordered state machine of steps that can run **once** or **repeatedly over a payload/parameter stream** (with isolated per-iteration state and optional shared job state).

### 2.1 Variable Scopes, Session Slots & State Isolation

| Scope | Syntax | Lifetime & Concurrency |
| :--- | :--- | :--- |
| **Session Slot** | `$slot.<name>` | Per-actor live credential & variable store (defined in `ScanJobSpec.session_slots`, with independent `CookieJar`, placements, TTL, and refresh lock). Each `FlowStep` selects which `session_slot` it runs as (e.g., Admin creates → Alice probes → Admin cleans up). |
| **Job-shared** | `$job.<name>` | Shared across all concurrent workers/runs (guarded by async RwLock; used for cross-run counters or shared tokens). |
| **Run-local** | `$run.<name>` | Isolated to a single flow execution / payload iteration (used for CSRF nonces, newly created object IDs, per-attempt correlation values). |
| **Step output** | `$steps.<stepId>.<name>` | Named extractions produced by an earlier step in the same run (mirrors WASMS `$steps.<stepId>.outputs.<name>`). |
| **Payload / Input** | `$payload.<id>` / `$input.<name>` | Current payload values injected for this iteration of a parameterized flow. |
| **Cookie Jar** | Per-slot (`SessionSlot.cookie_jar`) or Per-run (`FlowSpec.cookie_jar`) | Updates automatically from `Set-Cookie` headers without leaking cookies across actors or iterations. |

### 2.2 Extractors & Value Transforms

Every step can declare `extract: Vec<Extractor>` to pull values from the response, run an ordered pipeline of `Transform`s, and bind them into `$run.*`, `$job.*`, or `$steps.<id>.*`:

```rust
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Extractor {
    pub name: String,
    pub scope: VarScope,                   // StepOutput (default) | Run | Job
    pub source: ExtractSource,
    pub transforms: Vec<ValueTransform>,   // Applied in order to extracted bytes/string
    pub required: bool,                    // If true and missing, step evaluates as extraction failure
    pub default: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ExtractSource {
    /// Regex with capture group index (0 = full match, 1 = first group, etc.).
    Regex { target: ExtractTarget, pattern: String, group: usize },
    /// JSON Pointer (e.g. "/data/csrfToken") or JSONPath ("$.items[0].id").
    JsonPointer(String),
    JsonPath(String),
    /// XML / HTML XPath or CSS selector attribute/text extraction.
    XPath(String),
    CssSelector { selector: String, attr: Option<String> },
    /// Exact response metadata.
    Header { name: String, occurrence: Option<usize> },
    Cookie { name: String },
    StatusCode,
    BodyRaw,
    /// Metric-based extraction (e.g. feed previous step's TTFB or body length into a condition).
    Metric(MetricField),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ExtractTarget {
    StatusLine,
    HeadersRaw,
    Header(String),
    Body,
    RawWire,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum ValueTransform {
    Trim,
    Lowercase,
    Uppercase,
    UrlEncode,
    UrlDecode,
    Base64Encode,
    Base64Decode,
    HexEncode,
    HexDecode,
    JsonEscape,
    RegexReplace { pattern: String, replacement: String },
    Substring { start: usize, len: Option<usize> },
    Prefix(String),
    Suffix(String),
    /// Cryptographic & integrity transforms (common for signed APIs / PKCE).
    Hash { alg: HashAlg },                 // Sha256 | Sha512 | Md5
    Hmac { alg: HashAlg, key_expr: String },
    /// Simple numeric adjustment (e.g., increment extracted integer ID by +1).
    IntAdd(i64),
}
```

### 2.3 Step Actions, Branching & Teardown

A flow step can execute **any** core engine primitive—a single request, a pinned connection sequence, a synchronized gate, or a deliberate delay—then evaluate ordered `TransitionRule`s to decide what happens next:

```rust
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlowSpec {
    pub initial_vars: BTreeMap<String, String>,
    pub cookie_jar: CookieJarMode,         // None | PerRun | UseSessionSlot (default)
    /// Optional payload source to run this entire flow once per payload tuple
    /// (e.g., fresh CSRF fetch + submission + cleanup per payload). A payload that fails ends only its own run.
    /// `JobSnapshot.failed_runs` counts those, and `run_failures` has the payload, the error and that of the teardown.
    pub iterate_payloads: Option<PayloadIterationSpec>,
    /// Optional unmodified baseline control runs (tagged `attribution.is_baseline = true`).
    pub baseline: Option<BaselinePolicy>,
    pub max_steps_per_run: usize,          // Loop guard (default: 64)
    pub steps: Vec<FlowStep>,
    /// Always executed when a run finishes or aborts (mirrors WASMS Workflow `teardown`).
    pub teardown: Vec<FlowStep>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlowStep {
    pub id: String,
    /// Optional named SessionSlot override for this step (enables multi-actor flows).
    pub session_slot: Option<String>,
    pub action: StepAction,
    pub extract: Vec<Extractor>,
    /// Evaluated in order using the unified WASMS `Criterion` grammar; first matching rule
    /// determines the next transition. If empty or none match, advances sequentially.
    pub transitions: Vec<TransitionRule>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum StepAction {
    /// Send a single request through the deterministic materialization pipeline
    /// (SessionSlot -> Bindings/InsertionPoints -> DerivedFields -> Fixups -> Scope/Safety -> Send).
    Send {
        plan: RequestPlan,
        bindings: Vec<StepBinding>,        // Reuses chained `InsertionPoint` + variable template/expression
        pin_connection_alias: Option<String>, // Reuse a named PinnedConnection across steps in this run
    },
    /// Execute a synchronized batch/gate using variables extracted in prior steps!
    Gate {
        strategy: SyncStrategy,
        items: Vec<TemplatedStepRequest>,
    },
    /// Wait before next step (useful for delayed state checks or cooldowns).
    Sleep(Duration),
    /// Pure variable computation / mutation step without network I/O.
    SetVar { scope: VarScope, name: String, value_expr: String, transforms: Vec<ValueTransform> },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransitionRule {
    /// All unified WASMS `Criterion` rules must hold (AND). Empty list = unconditional fallback.
    pub when: Vec<Criterion>,
    pub action: TransitionAction,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum TransitionAction {
    Next,
    Goto { step_id: String },
    Retry { max_attempts: u32, delay: Duration },
    EndRun { outcome: RunOutcome },
    /// Emit a tagged hit / pin this step's exchange in storage, then continue.
    TagAndContinue { tag: String, pin_evidence: bool },
    /// Pause the owning SessionSlot (or entire job if no slot) and notify Orchestrator.
    PauseSlot { slot_id: Option<String>, reason: String, trigger_id: String },
}
```

#### Concrete Example: Parameterized CSRF Fetch → Submit → Conditional Retry → Teardown
1. **`fetch_form`**: `GET /profile` (with `cookie_jar: PerRun`) → regex-extract `<input name="_csrf" value="([^"]+)">` into `$run.csrf`.
2. **`submit`**: `POST /profile` binding `$run.csrf` into form field `_csrf` and `$payload.bio` into form field `bio`.
   - `when: [StatusEq(403), BodyContains("invalid_csrf")]` → `Goto { step_id: "fetch_form" }` (bounded by `max_steps_per_run` or `Retry`).
   - `when: [StatusEq(401)]` → `PauseJob { trigger_id: "session-expired" }`.
   - `when: [StatusEq(200)]` → `Next`.
3. **`verify`**: `GET /profile` → check if payload reflected / persisted.
4. **`teardown`**: `POST /profile/reset` restoring baseline state (always runs).

---

## 3. Tier 2 & 3: Programmatic Interface (`ScanContext`)

When declarative JSON flows aren't expressive enough (e.g., custom binary search over timing differentials, dynamic multi-step state machines, custom request signing, or Turbo Intruder-style adaptive queuing), callers drop down to **`ScanContext`**.

### 3.1 Core Rust `ScanProgram` Trait (In-Process)

```rust
#[async_trait]
pub trait ScanProgram: Send + Sync {
    async fn run(&self, ctx: ScanContext) -> Result<(), EngineError>;
}

/// Unified host context exposed to Rust ScanPrograms AND bridged into embedded scripts.
/// Every network call through `ScanContext` automatically honors:
/// - Safe-Scan Health Monitor (latency drift, 5xx/429, circuit breaker)
/// - Scope excludes & RPS/concurrency limits
/// - Job pause/resume/cancel signals & live session overrides
/// - ExchangeSink persistence & WebSocket telemetry streaming
#[derive(Clone)]
pub struct ScanContext { /* ... */ }

impl ScanContext {
    // --- Core Execution ---
    pub async fn send(&self, plan: RequestPlan) -> Result<ExchangeRecord, EngineError>;
    pub async fn connect(&self, target: &Target, opts: ConnectOptions) -> Result<Box<dyn PinnedConnection>, EngineError>;
    pub fn batch(&self, strategy: SyncStrategy) -> Box<dyn RequestBatch>;

    // --- Turbo Intruder-Style Async Queuing & Gates ---
    /// Queue a request onto the job's worker pool (optionally attached to a named gate).
    pub async fn queue(&self, plan: RequestPlan, gate: Option<&str>) -> Result<QueuedId, EngineError>;
    /// Release all requests staged behind `gate` using the job's configured SyncStrategy.
    pub async fn open_gate(&self, gate: &str, strategy: SyncStrategy) -> Result<BatchResult, EngineError>;

    // --- State, Helpers & Lifecycle ---
    pub fn vars(&self) -> &SharedVars;
    pub fn cookie_jar(&self) -> CookieJarHandle;
    pub async fn emit_tag(&self, exchange_id: ExchangeId, tag: &str, pin: bool);
    pub async fn log(&self, level: LogLevel, msg: impl Into<String>);
    /// Cooperatively pause if the user or Health Monitor paused the job; returns Err(Cancelled) if cancelled.
    pub async fn checkpoint(&self) -> Result<(), EngineError>;
}
```

### 3.2 Embedded Sandboxed Scripting (`engine-script`, Optional Crate)

To give the **daemon & Web UI** a first-class Turbo Intruder-like experience without requiring Rust compilation, `engine-script` introduces a `ScriptRuntime` trait supporting sandboxed async scripts submitted in `WorkloadSpec::Script`:

```rust
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScriptSpec {
    pub language: ScriptLanguage,          // e.g. Luau (default) | Js (optional feature)
    pub source: String,
    pub args: serde_json::Value,           // Parameters passed from Orchestrator / UI
    pub limits: ScriptLimits,              // Memory cap (e.g. 64 MiB), instruction/CPU timeout, no raw FS/net
}
```

**Recommended Default Embedded Runtime: Luau (`mlua` with `luau` feature)**
- Designed specifically for fast, safe sandboxing of untrusted/user-authored scripts (no raw filesystem/OS/socket access — all network I/O is forced through `ctx`, guaranteeing scope & Safe-Scan enforcement).
- Native async coroutine integration with Tokio (`ctx:send(...)` yields cleanly without blocking OS threads).
- Tiny binary & memory footprint, deterministic memory/instruction limits, and concise syntax.
- *(Alternative behind the same `ScriptRuntime` trait: QuickJS via `rquickjs` if JavaScript/TypeScript authoring is preferred to match a browser UI.)*

#### Example Script (Turbo Intruder-Style Multi-Step + Gate in Luau)

```lua
-- Submitted via JSON-RPC `jobs.create` with `workload: { type: "script", ... }`
function run(ctx, args)
  -- Step 1: Fetch fresh nonce & cart ID on a normal request
  local init = ctx:send(http.get(args.base_url .. "/checkout"))
  local csrf = extract.regex(init.body, 'name="_csrf" value="([^"]+)"', 1)
  if not csrf then
    ctx:log("warn", "CSRF token not found; aborting run")
    return
  end

  -- Transform extracted token if needed
  local sig = crypto.hmac_sha256_hex(args.signing_key, csrf .. ":" .. args.coupon)

  -- Step 2: Stage 20 coupon redemptions behind an HTTP/2 single-packet gate
  for i = 1, 20 do
    local req = http.post(args.base_url .. "/checkout/apply-coupon")
      :with_header("X-CSRF-Token", csrf)
      :with_header("X-Signature", sig)
      :with_json({ coupon = args.coupon, attempt = i })

    ctx:queue(req, "coupon-race")
  end

  local batch = ctx:open_gate("coupon-race", { strategy = "http2_single_packet", warm_ping = true })

  -- Step 3: Conditional follow-up based on gate results
  local accepted = 0
  for _, ex in ipairs(batch.exchanges) do
    if ex.metrics.status_code == 200 and string.find(ex.body, "discount_applied") then
      accepted = accepted + 1
      ctx:emit_tag(ex.exchange_id, "coupon-accepted", true)
    end
  end

  if accepted > 1 then
    -- Verify final cart balance
    local verify = ctx:send(http.get(args.base_url .. "/checkout/summary"))
    ctx:emit_tag(verify.exchange_id, "multi-apply-verified", true)
  end
end
```

### 3.3 Tier 3 External Interactive Sessions (`sessions.*` over WS / JSON-RPC)

For external Orchestrators (TypeScript, Python, Go, or LLM workflows) that want full programmatic control *outside* the engine without losing safety guardrails or telemetry:
- Client calls `sessions.open({ name, execution, rate, safety, retention, sink })` → receives `sessionId`.
- Client drives individual steps interactively (`sessions.send`, `sessions.connect`, `sessions.batch`, `sessions.updateSession`) in any order, parsing responses in its own runtime.
- `engine-server` tracks the session as a first-class job on the WebSocket telemetry bus, enforcing the Safe-Scan Health Monitor, scope excludes, RPS ceilings, and writing every exchange to the configured `ExchangeSink` (SQLite/HAR/stream).
- Client calls `sessions.close({ sessionId })` when done.
