//! Placeholder traits & stubs for QUIC / HTTP/3 transport and framing (Milestone 5).

use async_trait::async_trait;
use bytes::Bytes;
use engine_core::{EngineError, Target, WireRequest, WireResponse};

/// Transport abstraction allowing either Cloudflare `quiche` (sans-IO) or `quinn` (pure Rust).
#[async_trait]
pub trait QuicTransport: Send + Sync {
    async fn connect(&self, target: &Target) -> Result<Box<dyn H3Connection>, EngineError>;
}

/// Multiplexed HTTP/3 connection over QUIC streams.
#[async_trait]
pub trait H3Connection: Send {
    async fn send(&mut self, request: WireRequest) -> Result<WireResponse, EngineError>;
    async fn send_coalesced_burst(
        &mut self,
        requests: Vec<WireRequest>,
    ) -> Result<Vec<WireResponse>, EngineError>;
    async fn write_datagram(&mut self, payload: Bytes) -> Result<(), EngineError>;
}

pub fn unsupported_error() -> EngineError {
    EngineError::UnsupportedProtocol("http/3 not yet implemented (scheduled for Milestone 5)".into())
}
