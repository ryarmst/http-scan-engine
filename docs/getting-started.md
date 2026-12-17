# Getting Started

This guide walks through building `http-engine`, running the test suite, executing requests from Rust, and driving the headless daemon over HTTP/JSON-RPC and WebSockets.

## Prerequisites

- **Rust toolchain** (1.80+ / stable `rustup`)
- **C/C++ toolchain** (`build-essential` / `gcc` + `g++` for bundled SQLite3 and Luau VM compilation)
- *(Optional, only for `--features tls-boring`)* `cmake` and `clang`/`libclang-dev` to compile BoringSSL from source

## Building & Testing

```bash
# Build all 9 workspace crates (pure-Rust TLS + QUIC/HTTP/3 by default)
cargo build --workspace

# Run the full offline hermetic test suite
cargo test --workspace

# Enforce zero Clippy warnings across all crates and test targets
cargo clippy --workspace --all-targets -- -D warnings

# Generate local Rustdoc API documentation
cargo doc --workspace --no-deps --open
```

### Enabling Optional BoringSSL TLS Impersonation

To compile `BoringTlsConnector` (full BoringSSL GREASE, extension permutation, and JA3/JA4 parity):

```bash
cargo build -p engine-client --features tls-boring
```

### Running Optional Live Interoperability Tests

Live external network tests are marked `#[ignore]` so `cargo test` always remains fast and offline. You can run them explicitly when you have internet access:

```bash
# Live HTTPS HTTP/1.1 & HTTP/2 interop against PortSwigger's public test site
cargo test -p engine-client --test live_ginandjuice_interop -- --ignored --nocapture --test-threads=1

# Live internet HTTP/3 (QUIC + QPACK) interop against cloudflare-quic.com
cargo test -p engine-client --test milestone5_h3_tls_integration live_h3_cloudflare_quic_interop -- --ignored --nocapture
```

---

## Your First Request in Rust

Add `engine-core` and `engine-client` as dependencies, build an engine with `HttpEngineBuilder`, and send a `RequestPlan`:

```rust
use engine_client::{HttpEngine, HttpEngineBuilder};
use engine_core::{
    ClientFingerprintProfile, ProtocolPreference, RequestPlan, SafetyClass, ScopeGuardrail,
    Target, WireRequest,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Hard pre-send scope guardrail: only allow example.com, Safe requests only
    let guardrail = ScopeGuardrail::new(
        &[r"^https://example\.com/".into()],
        &[],
        SafetyClass::Safe,
    )?;

    let engine = HttpEngineBuilder::new()
        .with_scope_guardrail(guardrail)
        .build()?;

    let target = Target::https("example.com", 443)
        .with_protocol(ProtocolPreference::Auto); // ALPN h2 -> http/1.1 fallback

    let mut plan = RequestPlan::new(
        target,
        WireRequest::get("/").with_header("Accept", "text/html"),
    );
    plan.options.client_fingerprint = Some(ClientFingerprintProfile::chrome());

    let record = engine.send(plan).await?;
    let resp = record.response.as_ref().expect("response present");

    println!("Protocol : {:?}", record.metrics.protocol);
    println!("Status   : {:?}", resp.status_code);
    println!("TTFB     : {:?}", record.metrics.timings.ttfb);
    println!("Decoded  : {} bytes", record.metrics.response_body_decoded_bytes);
    println!("SHA-256  : {}", hex::encode(record.metrics.body_sha256));
    Ok(())
}
```

---

## Starting the Headless Daemon

`engine-server` exposes an authenticated HTTP/JSON-RPC 2.0 endpoint (`POST /rpc`), a liveness/capabilities endpoint (`GET /health`), and a bidirectional WebSocket (`GET /ws`):

```bash
HTTP_ENGINE_BIND=127.0.0.1:7742 \
HTTP_ENGINE_TOKEN=my-local-token \
HTTP_ENGINE_DB=/tmp/http-engine.sqlite \
cargo run -p engine-server
```

Check capabilities:

```bash
curl -s http://127.0.0.1:7742/health | jq
```

Query engine capabilities over JSON-RPC:

```bash
curl -s http://127.0.0.1:7742/rpc \
  -H "Authorization: Bearer my-local-token" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"engine.capabilities","params":{}}' | jq
```

See the [Control-Plane Daemon Guide](guides/daemon-usage.md) for the complete RPC and WebSocket reference.
