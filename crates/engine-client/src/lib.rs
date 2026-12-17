//! High-level HTTP engine client: keep-alive connection pool, pinned connections,
//! middleware hooks, scope guardrails, and synchronized request batches (gates).

pub mod batch;
pub mod engine;
pub mod hooks;
pub mod pinned;
pub mod pool;

pub use batch::{DefaultRequestBatch, RequestBatch};
pub use engine::{DefaultHttpEngine, HttpEngine, HttpEngineBuilder};
pub use hooks::{EngineHook, RequestContext, WireDirection};
pub use pinned::{H1PinnedConnection, H2PinnedConnection, PinnedConnection};
