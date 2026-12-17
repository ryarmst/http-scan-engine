use async_trait::async_trait;
use engine_core::{ConnectionId, EngineError, ExchangeRecord, RequestPlan};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WireDirection {
    Send,
    Recv,
}

pub struct RequestContext {
    pub plan: RequestPlan,
}

/// Scanner-layer extension point for middleware, scope/auth hooks, and wire observers.
#[async_trait]
pub trait EngineHook: Send + Sync {
    async fn before_request(&self, _ctx: &mut RequestContext) -> Result<(), EngineError> {
        Ok(())
    }

    async fn on_wire_bytes(&self, _conn: ConnectionId, _dir: WireDirection, _bytes: &[u8]) {}

    async fn after_exchange(&self, _record: &ExchangeRecord) {}
}
