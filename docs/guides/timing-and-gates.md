# Synchronized Timing Attacks & Gates

`http-engine` implements Turbo Intruder-style **synchronized request gates** via `HttpEngine::batch(SyncStrategy)` (`RequestBatch::queue` → `prepare` → `release`), backed by monotonic nanosecond timestamps in `InstrumentedStream` and `TimingReport`.

## Available Synchronization Strategies

| Strategy | Protocol | Mechanism |
| :--- | :--- | :--- |
| `SyncStrategy::Http1LastByteSync` | HTTP/1.1 | Opens `N` sockets during `prepare()`, sends every request minus its final `tail_bytes` (default `1`), aligns all `N` tasks on a `tokio::sync::Barrier`, disables Nagle (`TCP_NODELAY`), and flushes the final byte(s) simultaneously on `release()`. |
| `SyncStrategy::Http2SinglePacket` | HTTP/2 | Opens **one** shared HTTP/2 connection, optionally warms congestion control with a `PING`, stages all `K` streams (`HEADERS` + prefix `DATA`) withholding final `END_STREAM` frames, and emits all `K` closing frames in **one contiguous `write_all`** (optionally bracketed by Linux `TCP_CORK` even beneath TLS!). |
| `SyncStrategy::Http3Burst` | HTTP/3 (QUIC) | Opens **one** shared QUIC connection, opens `K` bidirectional streams sending `HEADERS` + body prefix during `prepare()`, and flushes all `K` closing `DATA` frames + QUIC `FIN` flags simultaneously across a barrier on `release()`. |
| `SyncStrategy::Concurrent` | Any | Runs queued items concurrently up to `max_in_flight`. |
| `SyncStrategy::Paced` | Any | Dispatches items sequentially with fixed `interval` + optional `jitter`. |

## Example: HTTP/2 Single-Packet Release

```rust
use engine_client::{HttpEngine, HttpEngineBuilder};
use engine_core::{RequestPlan, SyncStrategy, Target, WireRequest};

let engine = HttpEngineBuilder::new().build()?;
let target = Target::https("target.local", 443);

let mut gate = engine.batch(SyncStrategy::Http2SinglePacket {
    warm_ping: true,
    use_tcp_cork: true,
    final_frame_split_bytes: 1,
});

for i in 0..20 {
    gate.queue(RequestPlan::new(
        target.clone(),
        WireRequest::post("/api/redeem")
            .with_header("Content-Type", "application/json")
            .with_body(format!(r#"{{"code":"COUPON","attempt":{i}}}"#)),
    ));
}

// 1. Stage all 20 streams up to the synchronization barrier
let prep = gate.prepare().await?;
println!("Staged {} streams in {:?}", prep.staged_count, prep.prepare_duration);

// 2. Emit all 20 closing DATA(END_STREAM) frames in one contiguous write
let result = gate.release().await?;
println!(
    "Send spread: {:?}, TTFB spread: {:?}",
    result.send_spread, result.ttfb_spread
);
```

## Example: WebSocket Multi-Frame Burst

For stateful WebSocket race testing, `WsSession::send_burst(&frames, use_tcp_cork)` serializes all RFC 6455 frames into a single contiguous buffer and flushes them in one socket write (with optional Linux `TCP_CORK` + `TCP_NODELAY`):

```rust
use engine_ws::WsFrame;

let frames = vec![
    WsFrame::text(r#"{"action":"claim","id":1}"#),
    WsFrame::text(r#"{"action":"claim","id":1}"#),
    WsFrame::text(r#"{"action":"claim","id":1}"#),
];
ws.send_burst(&frames, true).await?;
```

## Interpreting `TimingReport`

Every `ExchangeRecord` carries split timings captured from monotonic clocks (`CLOCK_MONOTONIC` / `Instant`):

- `dns`, `tcp_connect`, `tls_handshake` (or QUIC handshake for HTTP/3): connection establishment durations (only populated on cold dials; `None` when `connection_reused == true`).
- `send`: time from first byte written to last byte flushed.
- `ttfb`: `first_byte_recv_mono_ns - last_byte_sent_mono_ns` (pure server processing + network RTT, uncontaminated by DNS/TLS setup).
- `headers_read`, `body_read`, `total`: exchange-only durations so cold and warm connections remain directly comparable for latency-drift and timing side-channel analysis.
- `BatchResult::send_spread` and `BatchResult::ttfb_spread`: exact nanosecond spread across all items in a synchronized batch.
