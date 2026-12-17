//! Headless `http-engine` control-plane daemon entrypoint (loopback-only by default).

use std::net::SocketAddr;

use engine_server::{build_app, ServerConfig};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() {
    let bind_addr: SocketAddr = std::env::var("HTTP_ENGINE_BIND")
        .unwrap_or_else(|_| "127.0.0.1:7742".to_string())
        .parse()
        .expect("invalid HTTP_ENGINE_BIND address");

    let mut cfg = ServerConfig::default();
    if let Ok(tok) = std::env::var("HTTP_ENGINE_TOKEN") {
        cfg.auth_token = tok;
    }
    if let Ok(db) = std::env::var("HTTP_ENGINE_DB") {
        cfg.sqlite_path = Some(db);
    }

    let token_display = cfg.auth_token.clone();
    let (app, _state) = build_app(cfg).expect("failed to initialize engine-server");

    let listener = TcpListener::bind(bind_addr)
        .await
        .expect("failed to bind engine-server listener");
    println!("http-engine-server listening on http://{bind_addr}");
    println!("Bearer token: {token_display}");

    axum::serve(listener, app)
        .await
        .expect("engine-server exited with error");
}
