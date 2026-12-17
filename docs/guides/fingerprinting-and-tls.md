# Browser Fingerprinting & TLS Impersonation

Modern WAFs and bot-management layers inspect **composite fingerprints** across TLS (`ClientHello` JA3/JA4), HTTP/2 (`SETTINGS` order/values, initial `WINDOW_UPDATE`, pseudo-header order), HTTP/3 (`SETTINGS` + GREASE), and HTTP header ordering. `http-engine` models all four layers together in `ClientFingerprintProfile`.

## Built-In Browser Presets

Use `ClientFingerprintProfile::chrome()`, `firefox()`, `safari()`, or `from_preset(name)`:

```rust
use engine_core::{ClientFingerprintProfile, RequestPlan, Target, WireRequest};

let mut plan = RequestPlan::new(
    Target::https("target.local", 443),
    WireRequest::get("/catalog")
        .with_header("Accept-Language", "en-US,en;q=0.9")
        .with_header("User-Agent", "Mozilla/5.0 ...")
        .with_header("Accept", "text/html,*/*;q=0.8"),
);
plan.options.client_fingerprint = Some(ClientFingerprintProfile::chrome());
```

What each preset aligns automatically:

| Layer | `chrome()` | `firefox()` | `safari()` |
| :--- | :--- | :--- | :--- |
| **TLS 1.3 Cipher Order** | `AES_128_GCM` → `AES_256_GCM` → `CHACHA20` | `AES_128_GCM` → `CHACHA20` → `AES_256_GCM` | `AES_256_GCM` → `CHACHA20` → `AES_128_GCM` |
| **TLS Curves / Groups** | `X25519` → `P256` → `P384` | `X25519` → `P256` → `P384` | `X25519` → `P256` → `P384` |
| **GREASE / Extension Permute** *(BoringSSL)* | GREASE + permute | Off | GREASE |
| **HTTP/2 Pseudo-Headers** | `:method`, `:authority`, `:scheme`, `:path` | `:method`, `:path`, `:authority`, `:scheme` | `:method`, `:scheme`, `:path`, `:authority` |
| **HTTP/2 `WINDOW_UPDATE`** | `15,663,105` | `12,517,377` | `10,485,760` |
| **HTTP/3 `SETTINGS`** | `MAX_FIELD_SECTION=262144` + GREASE | `MAX_FIELD_SECTION=65536` | `MAX_FIELD_SECTION=131072` + GREASE |
| **Default Header Order** | `sec-ch-ua*` → `user-agent` → `accept` → `sec-fetch-*` → `accept-encoding` → `accept-language` | `user-agent` → `accept` → `accept-language` → `accept-encoding` → `cookie` | `accept` → `sec-fetch-*` → `cookie` → `accept-language` → `user-agent` |

> **Verbatim Protection:** Header reordering is **never** applied to `WireRequest::RawBytes`, `WireRequest::RawFrames`, or `WireRequest::Structured` with `FixupPolicy::verbatim()`.

---

## Pure-Rust (`RustlsConnector`) vs. BoringSSL (`BoringTlsConnector`)

`engine-transport` defines a pluggable `TlsConnector` trait:

### 1. Default: `RustlsConnector` (Zero C/CMake Dependencies)

Works everywhere out of the box (and is shared by `quinn` for HTTP/3):
- Applies custom TLS 1.3 & TLS 1.2 cipher-suite ordering from `TlsFingerprintSpec`.
- Orders key-exchange groups (`X25519`, `P256`, `P384`), protocol version bounds (`Tls12`/`Tls13`), ALPN lists, and session ticket preferences.
- Supports custom root PEM CAs (`extra_root_certs_pem`), mTLS (`client_cert`), SNI overrides (`Target::with_sni_override`), and opt-in `danger_accept_invalid_certs` for local labs.

### 2. Opt-In: `BoringTlsConnector` (`--features tls-boring`)

For strict JA3/JA4 parity against bot detection requiring TLS GREASE, Chrome 110+ extension permutation, and exact BoringSSL signature-algorithm wire encoding, compile with `--features tls-boring` (requires `cmake` and `clang`/`libclang-dev`):

```rust
use engine_client::HttpEngineBuilder;

#[cfg(feature = "tls-boring")]
let engine = HttpEngineBuilder::new()
    .with_boring_tls()
    .build()?;
```

`TransportStream::BoringTls` still exposes `tcp_ref()`, so low-level `TCP_NODELAY` and Linux `TCP_CORK` keep working seamlessly even underneath BoringSSL.
