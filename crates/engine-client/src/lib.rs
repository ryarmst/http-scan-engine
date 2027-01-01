//! High-level HTTP engine client: keep-alive connection pool, pinned connections,
//! middleware hooks, scope guardrails, synchronized gates, multi-step flows,
//! session slots, safe-scan health monitor, rate budgets, and pluggable sinks.

pub mod batch;
mod cookies;
pub mod engine;
pub mod expand;
pub mod flow;
pub mod hooks;
pub mod job_runner;
pub mod pinned;
pub mod pool;
pub mod rate;
mod retention;
pub mod safety;
pub mod session;
pub mod sinks;

pub use batch::{DefaultRequestBatch, RequestBatch};
pub use engine::{DefaultHttpEngine, HttpEngine, HttpEngineBuilder};
pub use hooks::{EngineHook, RequestContext, WireDirection};
pub use expand::PayloadList;
pub use job_runner::{ExpandedJob, JobHandle, ProgramJobConfig, ScanContext, ScanProgram};
pub use pinned::{H1PinnedConnection, H2PinnedConnection, H3PinnedConnection, PinnedConnection};
pub use rate::{
    AutoTuneAdjustment, AutoTuneController, DynamicConcurrencyGate, DynamicConcurrencyPermit,
    JobRateLimiter, PayloadStore, RateBudgetManager,
};
pub use safety::{HealthDecision, HealthMonitor};
pub use session::{header_placement, parse_set_cookie_pair, SessionSlotManager, SlotObserveOutcome};
pub use sinks::{
    canonical_json_string, exchange_to_wasms_har, BucketOrder, ChannelSink, Deleted, ExchangeQueryFilter, ExchangeSink,
    ExchangeSummary, ExchangeSummaryRow, FanoutSink, GroupField, HarSink, JsonlSink, MemorySink,
    Purged, RedactionNote, SqliteSink, SummaryBucket, TruncationNote,
    WasmsHarExchange, WasmsRedactionRules,
};
