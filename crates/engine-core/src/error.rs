use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Primary error type returned across `http-engine` crates.
#[derive(Debug, Error)]
pub enum EngineError {
    #[error("invalid URL or target: {0}")]
    InvalidTarget(String),

    #[error("unsupported protocol or feature: {0}")]
    UnsupportedProtocol(String),

    #[error("scope guardrail blocked target {target}: {reason}")]
    ScopeBlocked { target: String, reason: String },

    #[error("safety class {actual:?} exceeds allowed ceiling {max_allowed:?}")]
    SafetyClassExceeded {
        actual: crate::SafetyClass,
        max_allowed: crate::SafetyClass,
    },

    #[error("insertion error: {0}")]
    Insertion(String),

    #[error("derived field computation error: {0}")]
    DerivedField(String),

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("protocol parse error: {0}")]
    Parse(String),

    #[error("transport error: {0}")]
    Transport(String),

    #[error("TLS error: {0}")]
    Tls(String),

    #[error("proxy error: {0}")]
    Proxy(String),

    #[error("timeout during {stage}: {detail}")]
    Timeout { stage: &'static str, detail: String },

    #[error("connection closed: {0}")]
    ConnectionClosed(String),

    #[error("batch error: {0}")]
    Batch(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Serializable error snapshot stored on an `ExchangeRecord` when a single exchange fails.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExchangeError {
    pub kind: String,
    pub message: String,
}

impl ExchangeError {
    /// Whether the scope or safety check refused the request, so that nothing was sent.
    pub fn is_blocked(&self) -> bool {
        matches!(self.kind.as_str(), "scope_blocked" | "safety_class_exceeded")
    }
}

impl From<&EngineError> for ExchangeError {
    fn from(err: &EngineError) -> Self {
        let kind = match err {
            EngineError::InvalidTarget(_) => "invalid_target",
            EngineError::UnsupportedProtocol(_) => "unsupported_protocol",
            EngineError::ScopeBlocked { .. } => "scope_blocked",
            EngineError::SafetyClassExceeded { .. } => "safety_class_exceeded",
            EngineError::Insertion(_) => "insertion",
            EngineError::DerivedField(_) => "derived_field",
            EngineError::Serialization(_) => "serialization",
            EngineError::Parse(_) => "parse",
            EngineError::Transport(_) => "transport",
            EngineError::Tls(_) => "tls",
            EngineError::Proxy(_) => "proxy",
            EngineError::Timeout { .. } => "timeout",
            EngineError::ConnectionClosed(_) => "connection_closed",
            EngineError::Batch(_) => "batch",
            EngineError::Io(_) => "io",
        };
        Self {
            kind: kind.to_string(),
            message: err.to_string(),
        }
    }
}
