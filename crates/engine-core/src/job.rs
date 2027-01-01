//! Versioned Scan IR (`scan-ir/v1`): `ScanJobSpec`, `SessionSlotSpec`, `FlowSpec`,
//! `SafetyPolicy`, `RatePolicy`, `RateBudget`, `TriggerRule`, and real-time event/snapshot types.

use std::collections::BTreeMap;
use std::time::Duration;

use bytes::Bytes;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::wire::serde_bytes_flex;
use crate::{
    ClientFingerprintProfile, Criterion, DerivedField, ExchangeId, InsertionPoint, JobId,
    ProtocolPreference, ProxyConfig, RequestPlan, RetentionPolicy, SafetyClass, SocketOptions,
    SyncStrategy, TimeoutConfig, TlsProfile,
};

pub const SCAN_IR_VERSION: &str = "scan-ir/v1";

/// Top-level declarative scan job specification (versioned Scan IR v1).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanJobSpec {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    #[serde(default)]
    pub job_id: Option<JobId>,
    pub name: String,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,

    /// Named multi-actor credential slots (e.g., "customer-a", "admin", "anon").
    #[serde(default)]
    pub session_slots: Vec<SessionSlotSpec>,

    /// Reusable inline or content-addressed payload sets referenced by key.
    #[serde(default)]
    pub payload_sets: BTreeMap<String, PayloadSource>,

    pub workload: WorkloadSpec,

    #[serde(default)]
    pub execution: ExecutionPolicy,

    #[serde(default)]
    pub rate: RatePolicy,

    #[serde(default)]
    pub safety: SafetyPolicy,

    #[serde(default)]
    pub triggers: Vec<TriggerRule>,

    #[serde(default)]
    pub retention: RetentionPolicy,
}

fn default_schema_version() -> String {
    SCAN_IR_VERSION.to_string()
}

/// Per-actor live credential & cookie container inside a job.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionSlotSpec {
    pub slot_id: String,
    #[serde(default)]
    pub state_id: Option<String>,
    #[serde(default)]
    pub placements: Vec<SessionPlacement>,
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
    /// Each is sent only where a browser would send it.
    #[serde(default)]
    pub cookies: Vec<SlotCookie>,
    /// Keep the cookies that responses set, change and delete.
    #[serde(default = "default_true")]
    pub cookie_jar: bool,
    #[serde(default)]
    pub connection_affinity: SlotConnectionAffinity,
    #[serde(default)]
    pub expires_after_secs: Option<u64>,
    #[serde(default)]
    pub refresh_margin_secs: Option<u64>,
    /// Response criteria suggesting this session *may* have expired (e.g. `$statusCode == 401`).
    #[serde(default)]
    pub suspect_expired: Vec<Criterion>,
    /// Optional single-flight check (e.g. `GET /me` -> 200) verifying real expiry vs expected denial.
    #[serde(default)]
    pub verify_session: Option<SessionVerifyCheck>,
    #[serde(default = "default_auth_retries")]
    pub max_auth_retries: u8,
}

fn default_true() -> bool {
    true
}

fn default_auth_retries() -> u8 {
    2
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionPlacement {
    pub target: InsertionPoint,
    #[serde(with = "serde_bytes_flex")]
    pub value: Bytes,
    /// Only requests to these origins get it, such as `https://api.shop.example`. Empty for all.
    #[serde(default)]
    pub origins: Vec<String>,
}

/// A cookie as a browser keeps it, in the format of Playwright.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SlotCookie {
    pub name: String,
    pub value: String,
    /// With a dot in front, subdomains get it too. Without one, only this host does.
    pub domain: String,
    #[serde(default = "root_path")]
    pub path: String,
    /// In seconds since 1970, or -1 for a cookie that ends with the browser.
    #[serde(default = "no_expiry")]
    pub expires: f64,
    #[serde(default)]
    pub http_only: bool,
    #[serde(default)]
    pub secure: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_site: Option<String>,
}

fn root_path() -> String {
    "/".into()
}

fn no_expiry() -> f64 {
    -1.0
}

/// What a slot holds now, so that its session can go back to where it came from.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionSlotState {
    pub placements: Vec<SessionPlacement>,
    pub vars: BTreeMap<String, String>,
    pub cookies: Vec<SlotCookie>,
    /// Why the slot waits for a new session, if it does.
    pub paused: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SlotConnectionAffinity {
    #[default]
    Pooled,
    SlotOwned,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SessionVerifyCheck {
    pub request: RequestPlan,
    pub valid_criteria: Vec<Criterion>,
}

/// Runtime credential refresh payload applied via `JobHandle::update_session_slot`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SessionSlotUpdate {
    pub placements: Option<Vec<SessionPlacement>>,
    pub vars: Option<BTreeMap<String, String>>,
    /// Replaces all cookies of the slot.
    pub cookies: Option<Vec<SlotCookie>>,
    pub reset_ttl_secs: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BaselinePolicy {
    pub initial_samples: usize,
    #[serde(default)]
    pub every_n_requests: Option<usize>,
}

impl Default for BaselinePolicy {
    fn default() -> Self {
        Self {
            initial_samples: 1,
            every_n_requests: None,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PayloadSource {
    Inline {
        #[serde(default)]
        sha256: Option<String>,
        items: Vec<String>,
    },
    ContentAddressed {
        sha256: String,
    },
    IntRange {
        start: i64,
        end: i64,
        #[serde(default = "default_step")]
        step: i64,
    },
}

fn default_step() -> i64 {
    1
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CombinatorMode {
    #[default]
    Sniper,
    BatteringRam,
    Pitchfork,
    ClusterBomb,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TemplateTarget {
    pub base: RequestPlan,
    pub insertion_points: Vec<InsertionPoint>,
    pub payload_set_refs: Vec<String>,
    #[serde(default)]
    pub attack_mode: CombinatorMode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptLanguage {
    #[default]
    Luau,
    Js,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScriptLimits {
    pub max_memory_bytes: usize,
    pub timeout_ms: u64,
}

impl Default for ScriptLimits {
    fn default() -> Self {
        Self {
            max_memory_bytes: 64 * 1024 * 1024,
            timeout_ms: 60_000,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScriptSpec {
    #[serde(default)]
    pub language: ScriptLanguage,
    pub source: String,
    #[serde(default)]
    pub args: serde_json::Value,
    #[serde(default)]
    pub limits: ScriptLimits,
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkloadSpec {
    Requests {
        items: Vec<RequestPlan>,
    },
    Templated {
        base: RequestPlan,
        insertion_points: Vec<InsertionPoint>,
        payload_set_refs: Vec<String>,
        #[serde(default)]
        attack_mode: CombinatorMode,
        #[serde(default)]
        baseline: Option<BaselinePolicy>,
    },
    MultiTemplated {
        targets: Vec<TemplateTarget>,
        #[serde(default)]
        baseline: Option<BaselinePolicy>,
    },
    Batched {
        strategy: SyncStrategy,
        rounds: usize,
        #[serde(default)]
        round_delay: Duration,
        #[serde(default)]
        setup: Vec<FlowStep>,
        items: Vec<RequestPlan>,
        #[serde(default)]
        teardown: Vec<FlowStep>,
    },
    Flow(FlowSpec),
    Script(ScriptSpec),
}

// --- Declarative Multi-Step FlowSpec ---

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CookieJarMode {
    None,
    PerRun,
    #[default]
    UseSessionSlot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VarScope {
    #[default]
    StepOutput,
    Run,
    Job,
    Slot,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PayloadIterationSpec {
    pub payload_set_ref: String,
    pub var_name: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlowSpec {
    #[serde(default)]
    pub initial_vars: BTreeMap<String, String>,
    #[serde(default)]
    pub cookie_jar: CookieJarMode,
    #[serde(default)]
    pub iterate_payloads: Option<PayloadIterationSpec>,
    #[serde(default)]
    pub baseline: Option<BaselinePolicy>,
    #[serde(default = "default_max_steps")]
    pub max_steps_per_run: usize,
    pub steps: Vec<FlowStep>,
    #[serde(default)]
    pub teardown: Vec<FlowStep>,
}

fn default_max_steps() -> usize {
    64
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlowStep {
    pub id: String,
    #[serde(default)]
    pub session_slot: Option<String>,
    pub action: StepAction,
    #[serde(default)]
    pub extract: Vec<Extractor>,
    #[serde(default)]
    pub transitions: Vec<TransitionRule>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StepBinding {
    pub target: InsertionPoint,
    /// Template string supporting `{$run.x}`, `{$job.x}`, `{$slot.x}`, `{$steps.id.name}`, `{$payload.x}`.
    pub value_expr: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TemplatedStepRequest {
    pub plan: RequestPlan,
    #[serde(default)]
    pub bindings: Vec<StepBinding>,
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StepAction {
    Send {
        plan: RequestPlan,
        #[serde(default)]
        bindings: Vec<StepBinding>,
        #[serde(default)]
        pin_connection_alias: Option<String>,
    },
    Gate {
        strategy: SyncStrategy,
        items: Vec<TemplatedStepRequest>,
    },
    Sleep {
        duration: Duration,
    },
    SetVar {
        scope: VarScope,
        name: String,
        value_expr: String,
        #[serde(default)]
        transforms: Vec<ValueTransform>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Extractor {
    pub name: String,
    #[serde(default)]
    pub scope: VarScope,
    pub source: ExtractSource,
    #[serde(default)]
    pub transforms: Vec<ValueTransform>,
    #[serde(default)]
    pub required: bool,
    #[serde(default)]
    pub default: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExtractTarget {
    StatusLine,
    HeadersRaw,
    #[default]
    Body,
    RawWire,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MetricField {
    StatusCode,
    TtfbMs,
    TotalMs,
    ResponseBodyBytes,
    ResponseLineCount,
    ResponseWordCount,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExtractSource {
    Regex {
        #[serde(default)]
        target: ExtractTarget,
        pattern: String,
        #[serde(default = "default_group_1")]
        group: usize,
    },
    JsonPointer {
        pointer: String,
    },
    JsonPath {
        path: String,
    },
    XPath {
        path: String,
    },
    Header {
        name: String,
        #[serde(default)]
        occurrence: Option<usize>,
    },
    Cookie {
        name: String,
    },
    StatusCode,
    BodyRaw,
    Metric {
        field: MetricField,
    },
}

fn default_group_1() -> usize {
    1
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HashAlg {
    Sha256,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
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
    RegexReplace {
        pattern: String,
        replacement: String,
    },
    Substring {
        start: usize,
        #[serde(default)]
        len: Option<usize>,
    },
    Prefix {
        value: String,
    },
    Suffix {
        value: String,
    },
    Hash {
        alg: HashAlg,
    },
    Hmac {
        alg: HashAlg,
        key_expr: String,
    },
    IntAdd {
        delta: i64,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TransitionRule {
    #[serde(default)]
    pub when: Vec<Criterion>,
    pub action: TransitionAction,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunOutcome {
    Completed,
    Skipped,
    Aborted,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum TransitionAction {
    Next,
    Goto { step_id: String },
    Retry { max_attempts: u32, delay: Duration },
    EndRun { outcome: RunOutcome },
    TagAndContinue { tag: String, pin_evidence: bool },
    PauseSlot {
        slot_id: Option<String>,
        reason: String,
        trigger_id: String,
    },
}

// --- Execution, Rate, Safety, Triggers & Telemetry ---

/// Applies to every request of a job, unless the request has its own setting.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ExecutionPolicy {
    pub protocol: Option<ProtocolPreference>,
    pub timeouts: Option<TimeoutConfig>,
    pub tls_profile: Option<TlsProfile>,
    pub client_fingerprint: Option<ClientFingerprintProfile>,
    pub proxy: Option<ProxyConfig>,
    pub socket_opts: Option<SocketOptions>,
    #[serde(default)]
    pub default_derived_fields: Vec<DerivedField>,
    /// Run a `multi_templated` job without the targets whose payloads can't be inserted, and
    /// report those in `JobSnapshot::skipped_targets`. By default such a job is refused.
    #[serde(default)]
    pub skip_invalid_targets: bool,
    /// How many requests the job may send. Everything that goes to a server counts, as in `JobSnapshot::sent`. The
    /// first request beyond that isn't sent, and the job ends as `aborted`.
    #[serde(default)]
    pub max_requests: Option<u64>,
}

/// Closed-loop adaptive concurrency & rate controller (AIMD + Vegas/BBR latency-knee & throughput plateau).
/// Automatically ramps concurrency upward to maximize safe throughput and backs off smoothly on
/// latency queueing knees, `429`/`503` rate limits, or transport errors.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AutoTunePolicy {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Starting in-flight concurrency during baseline calibration.
    #[serde(default = "default_at_init")]
    pub initial_concurrency: usize,
    /// Minimum in-flight concurrency floor during congestion backoff.
    #[serde(default = "default_at_min")]
    pub min_concurrency: usize,
    /// Hard upper ceiling on in-flight concurrency.
    #[serde(default = "default_at_max")]
    pub max_concurrency: usize,
    /// Optional hard RPS ceiling even while auto-tuning (`None` = concurrency-driven).
    #[serde(default)]
    pub max_rps: Option<f64>,
    /// Number of clean responses used to calibrate minimum baseline TTFB.
    #[serde(default = "default_at_calib")]
    pub calibration_samples: usize,
    /// Back off gently when window p95 TTFB exceeds `baseline_ttfb * latency_knee_multiplier`.
    #[serde(default = "default_at_knee")]
    pub latency_knee_multiplier: f64,
    /// Minimum absolute TTFB increase (ms) above baseline required before triggering latency backoff
    /// (prevents microsecond jitter on fast local networks from causing false slowdowns).
    #[serde(default = "default_at_knee_min_ms")]
    pub latency_knee_min_ms: u64,
    /// Multiplicative concurrency growth during initial slow-start before the first knee/plateau.
    #[serde(default = "default_at_slow_start")]
    pub slow_start_multiplier: f64,
    /// Additive concurrency increase per probe window in steady-state AIMD mode.
    #[serde(default = "default_at_add_step")]
    pub additive_step: usize,
    /// Concurrency multiplier on proactive latency-knee detection (e.g. `0.85`).
    #[serde(default = "default_at_lat_backoff")]
    pub latency_backoff_factor: f64,
    /// Concurrency/RPS multiplier on hard congestion (`429`, `503`, transport errors, e.g. `0.5`).
    #[serde(default = "default_at_err_backoff")]
    pub error_backoff_factor: f64,
    /// Minimum interval between ramp/probe evaluations in milliseconds.
    #[serde(default = "default_at_probe_ms")]
    pub probe_interval_ms: u64,
    /// Cool-down duration (ms) after a `429`/`503`/error backoff before probing upward again.
    #[serde(default = "default_at_cooldown_ms")]
    pub cooldown_after_limit_ms: u64,
}

fn default_at_init() -> usize {
    4
}
fn default_at_min() -> usize {
    1
}
fn default_at_max() -> usize {
    128
}
fn default_at_calib() -> usize {
    10
}
fn default_at_knee() -> f64 {
    1.75
}
fn default_at_knee_min_ms() -> u64 {
    25
}
fn default_at_slow_start() -> f64 {
    1.5
}
fn default_at_add_step() -> usize {
    2
}
fn default_at_lat_backoff() -> f64 {
    0.85
}
fn default_at_err_backoff() -> f64 {
    0.5
}
fn default_at_probe_ms() -> u64 {
    500
}
fn default_at_cooldown_ms() -> u64 {
    3000
}

impl Default for AutoTunePolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            initial_concurrency: default_at_init(),
            min_concurrency: default_at_min(),
            max_concurrency: default_at_max(),
            max_rps: None,
            calibration_samples: default_at_calib(),
            latency_knee_multiplier: default_at_knee(),
            latency_knee_min_ms: default_at_knee_min_ms(),
            slow_start_multiplier: default_at_slow_start(),
            additive_step: default_at_add_step(),
            latency_backoff_factor: default_at_lat_backoff(),
            error_backoff_factor: default_at_err_backoff(),
            probe_interval_ms: default_at_probe_ms(),
            cooldown_after_limit_ms: default_at_cooldown_ms(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RatePolicy {
    /// Requests per second ceiling (`None` = unlimited).
    pub requests_per_second: Option<f64>,
    pub max_concurrency: usize,
    #[serde(default)]
    pub jitter: Duration,
    /// Optional closed-loop auto-tuning controller to automatically find maximum safe throughput.
    #[serde(default)]
    pub auto_tune: Option<AutoTunePolicy>,
}

impl Default for RatePolicy {
    fn default() -> Self {
        Self {
            requests_per_second: None,
            max_concurrency: 16,
            jitter: Duration::ZERO,
            auto_tune: None,
        }
    }
}

impl RatePolicy {
    pub fn rps(rps: f64) -> Self {
        Self {
            requests_per_second: Some(rps),
            ..Self::default()
        }
    }

    pub fn auto_tuned(max_concurrency: usize) -> Self {
        let mut at = AutoTunePolicy::default();
        at.max_concurrency = max_concurrency.max(1);
        at.initial_concurrency = at.initial_concurrency.min(at.max_concurrency);
        Self {
            requests_per_second: None,
            max_concurrency: at.initial_concurrency,
            jitter: Duration::ZERO,
            auto_tune: Some(at),
        }
    }

    pub fn with_max_concurrency(mut self, max: usize) -> Self {
        self.max_concurrency = max.max(1);
        self
    }

    pub fn with_jitter(mut self, jitter: Duration) -> Self {
        self.jitter = jitter;
        self
    }

    pub fn with_auto_tune(mut self, policy: AutoTunePolicy) -> Self {
        self.max_concurrency = policy.initial_concurrency.max(1);
        self.auto_tune = Some(policy);
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RateBudgetKey {
    Host { host: String },
    SessionSlot { slot_id: String },
    Global,
    Custom { key: String },
}

/// Engine-wide keyed rate budget shared across all concurrent jobs.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RateBudget {
    pub key: RateBudgetKey,
    pub max_requests: u32,
    pub window: Duration,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LatencyStat {
    #[default]
    P50,
    P95,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LatencyDriftRule {
    pub throttle_multiplier: f64,
    pub pause_multiplier: f64,
    pub min_absolute_increase_ms: u64,
    #[serde(default)]
    pub metric: LatencyStat,
}

impl Default for LatencyDriftRule {
    fn default() -> Self {
        Self {
            throttle_multiplier: 2.0,
            pause_multiplier: 3.5,
            min_absolute_increase_ms: 200,
            metric: LatencyStat::P50,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SafetyPolicy {
    pub enabled: bool,
    pub baseline_samples: usize,
    pub window_size: usize,
    pub latency_drift: Option<LatencyDriftRule>,
    pub max_error_rate: Option<f32>,
    pub max_consecutive_errors: Option<usize>,
    pub max_5xx_rate: Option<f32>,
    pub respect_retry_after: bool,
    pub max_429_in_window: Option<usize>,
    pub throttle_backoff_factor: f32,
    pub min_rps_floor: f64,
    #[serde(default)]
    pub scope_allowlist: Vec<String>,
    #[serde(default)]
    pub scope_excludes: Vec<String>,
    #[serde(default = "default_max_safety")]
    pub max_safety_class: SafetyClass,
}

fn default_max_safety() -> SafetyClass {
    SafetyClass::ExternalSideEffect
}

impl Default for SafetyPolicy {
    fn default() -> Self {
        Self::safe_default()
    }
}

impl SafetyPolicy {
    pub fn safe_default() -> Self {
        Self {
            enabled: true,
            baseline_samples: 20,
            window_size: 50,
            latency_drift: Some(LatencyDriftRule::default()),
            max_error_rate: Some(0.15),
            max_consecutive_errors: Some(10),
            max_5xx_rate: Some(0.20),
            respect_retry_after: true,
            max_429_in_window: Some(5),
            throttle_backoff_factor: 0.5,
            min_rps_floor: 1.0,
            scope_allowlist: Vec::new(),
            scope_excludes: Vec::new(),
            max_safety_class: SafetyClass::ExternalSideEffect,
        }
    }

    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::safe_default()
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TriggerAction {
    TagOnly,
    PinEvidence,
    Throttle,
    Pause,
    Abort,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TriggerRule {
    pub id: String,
    pub criteria: Vec<Criterion>,
    pub action: TriggerAction,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobState {
    Pending,
    Running,
    Paused,
    Completed,
    Cancelled,
    Aborted,
    /// The job stopped because of an error. `JobSnapshot::error` says which.
    Failed,
    /// The daemon stopped before the job ended. What was sent last may have no stored result.
    Interrupted,
}

impl JobState {
    pub fn has_ended(self) -> bool {
        !matches!(self, Self::Pending | Self::Running | Self::Paused)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CircuitState {
    #[default]
    Closed,
    Throttled,
    OpenPaused,
    Aborted,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PauseReason {
    pub source: String,
    pub detail: String,
}

impl PauseReason {
    pub fn operator(detail: impl Into<String>) -> Self {
        Self {
            source: "operator".into(),
            detail: detail.into(),
        }
    }

    /// The job has sent as many requests as it may.
    pub fn request_limit(most: u64) -> Self {
        Self {
            source: "limit:max_requests".into(),
            detail: crate::EngineError::RequestLimit(most).to_string(),
        }
    }

    pub fn safety(rule: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            source: format!("safety:{}", rule.into()),
            detail: detail.into(),
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HealthSnapshot {
    pub circuit_state: CircuitState,
    pub baseline_p50_ms: Option<f64>,
    pub window_p50_ms: Option<f64>,
    pub latency_drift_ratio: Option<f64>,
    pub window_error_rate: f32,
    pub window_5xx_rate: f32,
    pub window_429_count: usize,
    pub effective_rps: Option<f64>,
    #[serde(default)]
    pub current_concurrency: Option<usize>,
    #[serde(default)]
    pub observed_rps: Option<f64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobSnapshot {
    pub job_id: JobId,
    pub name: String,
    pub state: JobState,
    pub pause_reason: Option<PauseReason>,
    /// Why the job is `failed`.
    #[serde(default)]
    pub error: Option<String>,
    /// Requests that got a response.
    pub completed: u64,
    /// Requests the job will attempt, if that is known when it starts.
    pub total: Option<u64>,
    /// Requests that were attempted and got no response.
    pub failed: u64,
    /// Requests that the scope or safety check refused. Nothing was sent.
    #[serde(default)]
    pub blocked: u64,
    /// Requests that went out, also those without a record of their own: redirects that were followed, requests that
    /// were sent again, and the checks whether a session still works. It includes requests whose connection failed.
    #[serde(default)]
    pub sent: u64,
    #[serde(default)]
    pub skipped_targets: Vec<SkippedTarget>,
    /// How many runs of a flow failed, such as the run of one payload.
    #[serde(default)]
    pub failed_runs: u64,
    /// The first 100 of them, and runs whose teardown failed.
    #[serde(default)]
    pub run_failures: Vec<RunFailure>,
    pub trigger_hits: u64,
    pub paused_slots: Vec<String>,
    pub health: HealthSnapshot,
}

/// One run of a flow that didn't go as planned.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunFailure {
    /// As in the `attribution` of its requests.
    pub run_id: String,
    /// Position in the payload set, if the flow repeats its steps for each payload.
    #[serde(default)]
    pub payload_index: Option<u64>,
    /// Why its steps ended early. Missing if only the teardown failed.
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub teardown_error: Option<String>,
}

/// A target of a `multi_templated` job that was left out, because its payloads can't be inserted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedTarget {
    /// Position in `targets`.
    pub index: usize,
    pub interaction_id: Option<String>,
    pub error: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobSummary {
    pub job_id: JobId,
    pub name: String,
    pub final_state: JobState,
    pub completed: u64,
    pub failed: u64,
    pub blocked: u64,
    pub trigger_hits: u64,
    pub duration: Duration,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EngineEvent {
    JobLifecycle {
        job_id: JobId,
        state: JobState,
        reason: Option<String>,
        ts: DateTime<Utc>,
    },
    SafetyAlert {
        job_id: JobId,
        rule: String,
        action_taken: String,
        detail: String,
        health: HealthSnapshot,
        ts: DateTime<Utc>,
    },
    SlotAuthExpired {
        job_id: JobId,
        slot_id: String,
        state_id: Option<String>,
        reason: String,
        ts: DateTime<Utc>,
    },
    SlotResumed {
        job_id: JobId,
        slot_id: String,
        ts: DateTime<Utc>,
    },
    TriggerMatched {
        job_id: JobId,
        exchange_id: ExchangeId,
        rule_id: String,
        action: TriggerAction,
        ts: DateTime<Utc>,
    },
    Telemetry {
        snapshot: JobSnapshot,
        ts: DateTime<Utc>,
    },
    AutoTuneAdjusted {
        job_id: JobId,
        old_concurrency: usize,
        new_concurrency: usize,
        effective_rps: Option<f64>,
        observed_rps: f64,
        p95_ttfb_ms: Option<f64>,
        reason: String,
        ts: DateTime<Utc>,
    },
}
