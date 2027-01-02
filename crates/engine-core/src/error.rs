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

    /// The job has sent as many requests as it may. This one wasn't sent.
    #[error("the job may send only {0} requests")]
    RequestLimit(u64),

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

    /// The connection closed before the request was sent.
    #[error("connection closed: {0}")]
    NotSent(String),

    /// An HTTP/2 server got the request and guarantees that it didn't process it (RFC 9113, section 8.7).
    #[error("connection closed: {0}")]
    Refused(String),

    /// The request failed, and it or one of its redirects had been sent twice. See
    /// [`crate::ExchangeRecord::resent`].
    #[error("{0} (a request was sent twice, because a reused connection closed without a response)")]
    Resent(Box<EngineError>),

    /// The job, session or exchange that was asked for isn't known.
    #[error("{0}")]
    NotFound(String),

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

impl ExchangeError {
    /// Whether the request wasn't sent because the job has reached its `max_requests`.
    pub fn is_request_limit(&self) -> bool {
        self.kind == "request_limit"
    }
}

impl EngineError {
    /// Whether the job has reached its `max_requests`.
    pub fn is_request_limit(&self) -> bool {
        match self {
            EngineError::RequestLimit(_) => true,
            EngineError::Resent(err) => err.is_request_limit(),
            _ => false,
        }
    }

    /// The name stored as `error_kind`.
    pub fn kind(&self) -> &'static str {
        match self {
            EngineError::InvalidTarget(_) => "invalid_target",
            EngineError::UnsupportedProtocol(_) => "unsupported_protocol",
            EngineError::ScopeBlocked { .. } => "scope_blocked",
            EngineError::SafetyClassExceeded { .. } => "safety_class_exceeded",
            EngineError::RequestLimit(_) => "request_limit",
            EngineError::Insertion(_) => "insertion",
            EngineError::DerivedField(_) => "derived_field",
            EngineError::Serialization(_) => "serialization",
            EngineError::Parse(_) => "parse",
            EngineError::Transport(_) => "transport",
            EngineError::Tls(_) => "tls",
            EngineError::Proxy(_) => "proxy",
            EngineError::Timeout { .. } => "timeout",
            EngineError::ConnectionClosed(_) | EngineError::NotSent(_) | EngineError::Refused(_) => "connection_closed",
            EngineError::Resent(err) => err.kind(),
            EngineError::NotFound(_) => "not_found",
            EngineError::Batch(_) => "batch",
            EngineError::Io(_) => "io",
        }
    }
}

impl From<&EngineError> for ExchangeError {
    fn from(err: &EngineError) -> Self {
        Self {
            kind: err.kind().to_string(),
            message: err.to_string(),
        }
    }
}
