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
    pub cookies: Option<BTreeMap<String, String>>,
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
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RatePolicy {
    /// Requests per second ceiling (`None` = unlimited).
    pub requests_per_second: Option<f64>,
    pub max_concurrency: usize,
    #[serde(default)]
    pub jitter: Duration,
}

impl Default for RatePolicy {
    fn default() -> Self {
        Self {
            requests_per_second: None,
            max_concurrency: 16,
            jitter: Duration::ZERO,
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

    pub fn with_max_concurrency(mut self, max: usize) -> Self {
        self.max_concurrency = max.max(1);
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
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobSnapshot {
    pub job_id: JobId,
    pub name: String,
    pub state: JobState,
    pub pause_reason: Option<PauseReason>,
    pub completed: u64,
    pub total: Option<u64>,
    pub failed: u64,
    pub trigger_hits: u64,
    pub paused_slots: Vec<String>,
    pub health: HealthSnapshot,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JobSummary {
    pub job_id: JobId,
    pub name: String,
    pub final_state: JobState,
    pub completed: u64,
    pub failed: u64,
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
}
