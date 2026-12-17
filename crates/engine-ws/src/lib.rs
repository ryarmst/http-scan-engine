//! Placeholder traits & frame types for future WebSocket scanning engine (Milestone 6).

use async_trait::async_trait;
use bytes::Bytes;
use engine_core::EngineError;
use engine_transport::UpgradedStream;

/// Raw WebSocket wire frame (supports malformed opcodes, RSV bits, masking, and fragmentation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WsFrame {
    pub fin: bool,
    pub rsv: u8,
    pub opcode: u8,
    pub masked: bool,
    pub payload: Bytes,
}

/// Stateful WebSocket session constructed from an HTTP `101 Switching Protocols` handoff.
#[async_trait]
pub trait WsSession: Send {
    async fn send_frame(&mut self, frame: WsFrame) -> Result<(), EngineError>;
    async fn recv_frame(&mut self) -> Result<Option<WsFrame>, EngineError>;
    async fn close(&mut self, code: u16, reason: &str) -> Result<(), EngineError>;
}

/// Placeholder factory consuming an `engine-h1` upgraded stream.
pub fn from_upgraded(_stream: UpgradedStream) -> Result<Box<dyn WsSession>, EngineError> {
    Err(EngineError::UnsupportedProtocol(
        "websocket engine not yet implemented (scheduled for Milestone 6)".into(),
    ))
}
