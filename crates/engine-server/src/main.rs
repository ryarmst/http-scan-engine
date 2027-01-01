//! Headless `http-engine` control-plane daemon entrypoint (loopback-only by default).

use std::net::SocketAddr;

use engine_server::{build_app, ServerConfig};
use tokio::net::TcpListener;

fn main() {
    let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
    rt_builder.enable_all();

    let configured_threads = std::env::var("HTTP_ENGINE_WORKER_THREADS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0);
    if let Some(n) = configured_threads {
        rt_builder.worker_threads(n);
    }

    let rt = rt_builder
        .build()
        .expect("failed to build Tokio runtime for engine-server");

    rt.block_on(async move {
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
        if let Some(n) = std::env::var("HTTP_ENGINE_MAX_IDLE_PER_HOST")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
        {
            cfg.max_idle_per_host = n;
        }
        if let Some(n) = std::env::var("HTTP_ENGINE_MAX_H2_STREAMS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
        {
            cfg.max_streams_per_h2_conn = n.max(1);
        }
        if let Some(n) = std::env::var("HTTP_ENGINE_MAX_H3_STREAMS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
        {
            cfg.max_streams_per_h3_conn = n.max(1);
        }

        if let Ok(max) = std::env::var("HTTP_ENGINE_MAX_JOB_REQUESTS") {
            cfg.max_job_requests = max.parse().expect("invalid HTTP_ENGINE_MAX_JOB_REQUESTS");
        }

        if let Ok(max) = std::env::var("HTTP_ENGINE_MAX_REQUEST_BYTES") {
            cfg.max_request_bytes = max.parse().expect("invalid HTTP_ENGINE_MAX_REQUEST_BYTES");
        }

        let token_display = cfg.auth_token.clone();
        let (app, state) = build_app(cfg).expect("failed to initialize engine-server");

        let listener = TcpListener::bind(bind_addr)
            .await
            .expect("failed to bind engine-server listener");
        // The address that was really bound: with port 0, the system chooses a free one, and a caller reads it here.
        let bound = listener.local_addr().unwrap_or(bind_addr);
        println!("http-engine-server listening on http://{bound}");
        if let Some(n) = configured_threads {
            println!("Tokio worker threads: {n}");
        }
        println!("Bearer token: {token_display}");

        tokio::select! {
            served = axum::serve(listener, app) => served.expect("engine-server exited with error"),
            () = asked_to_stop() => {}
        }
        // Results that are queued for the database are written before the process ends. Jobs that still run are
        // shown as interrupted after the next start.
        if let Err(e) = state.sqlite.flush_async().await {
            eprintln!("results could not be written on shutdown: {e}");
        }
    });
}

/// Ends on Ctrl+C or, on Unix, on SIGTERM.
async fn asked_to_stop() {
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    {
        let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to listen for SIGTERM");
        tokio::select! {
            () = interrupt => {}
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    interrupt.await;
}
