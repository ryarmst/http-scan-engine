//! Thin HTTP/JSON-RPC 2.0 + bidirectional WebSocket control-plane daemon wrapping `engine-client`
//! and `engine-script`.

pub mod rpc;
pub mod state;
pub mod ws;

use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderValue, Method};
use axum::routing::{get, post};
use axum::Router;
use engine_core::EngineError;
use tower_http::cors::{Any, CorsLayer};

pub use state::{BusMessage, LiveExchangeSummary, ServerConfig, ServerState};

/// Build the Axum router and shared `ServerState`.
pub fn build_app(config: ServerConfig) -> Result<(Router, Arc<ServerState>), EngineError> {
    let origins: Vec<HeaderValue> = config
        .allowed_origins
        .iter()
        .filter_map(|o| o.parse::<HeaderValue>().ok())
        .collect();

    let cors = if origins.is_empty() {
        CorsLayer::new()
            .allow_origin(Any)
            .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
            .allow_headers(Any)
    } else {
        CorsLayer::new()
            .allow_origin(origins)
            .allow_methods([Method::GET, Method::POST, Method::OPTIONS])
            .allow_headers(Any)
    };

    let max_request_bytes = config.max_request_bytes;
    let state = ServerState::new(config)?;
    let router = Router::new()
        .route("/health", get(rpc::health_handler))
        .route("/rpc", post(rpc::rpc_handler).layer(DefaultBodyLimit::max(max_request_bytes)))
        .route("/ws", get(ws::ws_handler))
        .layer(cors)
        .with_state(state.clone());

    Ok((router, state))
}
