use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use engine_client::{HttpEngine, HttpEngineBuilder};
use engine_core::{
    ConnectOptions, EngineError, FixupPolicy, ParseAnomaly, Protocol, ProtocolPreference,
    RedirectPolicy, RequestOptions, RequestPlan, SafetyClass, ScopeGuardrail, SyncStrategy, Target,
    WireRequest,
};
use engine_transport::tls_profile_with_root_pem;
use flate2::write::GzEncoder;
use flate2::Compression;
use rustls::pki_types::PrivateKeyDer;
use std::io::Write;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_rustls::TlsAcceptor;

/// 1. Standard HTTP/1.1 keep-alive pooling, metrics, and structure hash.
#[tokio::test]
async fn h1_keep_alive_connection_reuse_and_metrics() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_clone = accepted.clone();

    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        accepted_clone.fetch_add(1, Ordering::SeqCst);

        // Serve 2 sequential requests on the same persistent TCP socket.
        for i in 1..=2 {
            let mut buf = [0u8; 1024];
            let n = sock.read(&mut buf).await.unwrap();
            assert!(n > 0);
            let body = format!(r#"{{"req":{i},"status":"ok"}}"#);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
            sock.flush().await.unwrap();
        }
    });

    let engine = HttpEngineBuilder::new().build().unwrap();
    let url = format!("http://127.0.0.1:{}/items", addr.port());

    let r1 = engine.get(&url).await.unwrap();
    let r2 = engine.get(&url).await.unwrap();

    assert_eq!(accepted.load(Ordering::SeqCst), 1, "expected 1 reused TCP connection");
    assert!(!r1.connection.reused);
    assert!(r2.connection.reused);
    assert_eq!(r1.connection.connection_id, r2.connection.connection_id);
    assert_eq!(r1.metrics.status_code, Some(200));
    assert_eq!(r2.metrics.status_code, Some(200));
    assert_eq!(r1.metrics.content_type.as_deref(), Some("application/json"));
    // Both JSON responses have identical schema structure despite different numeric values.
    assert_eq!(r1.metrics.structure_hash, r2.metrics.structure_hash);
    assert_ne!(r1.metrics.body_sha256, r2.metrics.body_sha256);

    srv.await.unwrap();
}

/// 2. Raw non-RFC wire preservation (exact request bytes + malformed/conflicting response anomalies).
#[tokio::test]
async fn raw_non_rfc_wire_fidelity_and_response_anomalies() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured_req = Arc::new(Mutex::new(Vec::new()));
    let cap_clone = captured_req.clone();

    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 2048];
        let n = sock.read(&mut buf).await.unwrap();
        cap_clone.lock().await.extend_from_slice(&buf[..n]);

        // Send a deliberately non-RFC response: LF-only line endings + conflicting CL & TE + chunked.
        let weird_resp = b"HTTP/1.1 200 Weird\nContent-Length: 99\nTransfer-Encoding: chunked\n\n5\r\nhello\r\n0\r\n\r\n";
        sock.write_all(weird_resp).await.unwrap();
        sock.flush().await.unwrap();
    });

    let engine = HttpEngineBuilder::new().build().unwrap();
    let raw_wire = "GET /raw/non-rfc?a=1 HTTP/1.1\r\nX-Z-Last: 1\r\nX-A-First: 2\r\nX-A-First: 3\r\nHost: custom.host\r\n\r\n";

    let plan = RequestPlan::new(
        Target::http("127.0.0.1", addr.port()),
        WireRequest::raw(raw_wire),
    )
    .with_options(RequestOptions::raw_capture());

    let rec = engine.send(plan).await.unwrap();
    srv.await.unwrap();

    // Exact byte-for-byte wire preservation on send.
    let received_by_server = captured_req.lock().await;
    assert_eq!(&received_by_server[..], raw_wire.as_bytes());
    assert_eq!(
        rec.request.raw_wire.as_deref(),
        Some(raw_wire.as_bytes())
    );

    // Tolerant parsing captured body AND recorded both RFC anomalies without failing.
    let resp = rec.response.as_ref().unwrap();
    assert_eq!(resp.status_code, Some(200));
    assert_eq!(&resp.body[..], b"hello");
    assert!(resp
        .anomalies
        .iter()
        .any(|a| matches!(a, ParseAnomaly::NonStandardLineEnding { .. })));
    assert!(resp
        .anomalies
        .iter()
        .any(|a| matches!(a, ParseAnomaly::ConflictingTransferEncodingAndContentLength)));
    assert!(rec.metrics.anomaly_count >= 2);

    // Also verify FixupPolicy::verbatim() preserves mismatched Content-Length without Host.
    let verbatim_req = WireRequest::post("/no-fixup")
        .with_fixups(FixupPolicy::verbatim())
        .with_header("Content-Length", "42")
        .with_body("tiny");
    let wire = verbatim_req
        .to_h1_bytes(&Target::http("example.test", 80))
        .unwrap();
    assert_eq!(
        std::str::from_utf8(&wire).unwrap(),
        "POST /no-fixup HTTP/1.1\r\nContent-Length: 42\r\n\r\ntiny"
    );
}

/// 3. Pinned connection: HTTP/1.1 pipelining + 101 Switching Protocols upgrade handoff with leftover bytes.
#[tokio::test]
async fn pinned_connection_pipelining_and_upgrade_handoff() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        // Conn 1: Pipelined 3 requests
        let (mut s1, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let mut total = 0;
        while total < 3 {
            let n = s1.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            let text = String::from_utf8_lossy(&buf[..n]);
            let count = text.matches("GET /pipe/").count();
            for k in 0..count {
                let id = total + k + 1;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\np{id}"
                );
                s1.write_all(resp.as_bytes()).await.unwrap();
            }
            s1.flush().await.unwrap();
            total += count;
        }

        // Conn 2: 101 Switching Protocols + immediate post-upgrade frame bytes
        let (mut s2, _) = listener.accept().await.unwrap();
        let _ = s2.read(&mut buf).await.unwrap();
        s2.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nFRAME_BYTES",
        )
        .await
        .unwrap();
        s2.flush().await.unwrap();
    });

    let engine = HttpEngineBuilder::new().build().unwrap();
    let target = Target::http("127.0.0.1", addr.port());

    // Pipelining test
    let mut conn = engine
        .connect(&target, ConnectOptions::default())
        .await
        .unwrap();
    let recs = conn
        .send_pipelined(
            vec![
                WireRequest::get("/pipe/1"),
                WireRequest::get("/pipe/2"),
                WireRequest::get("/pipe/3"),
            ],
            RequestOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(recs.len(), 3);
    assert_eq!(&recs[0].response.as_ref().unwrap().body[..], b"p1");
    assert_eq!(&recs[1].response.as_ref().unwrap().body[..], b"p2");
    assert_eq!(&recs[2].response.as_ref().unwrap().body[..], b"p3");

    // Upgrade handoff test
    let mut upg_conn = engine
        .connect(&target, ConnectOptions::default())
        .await
        .unwrap();
    let upg_rec = upg_conn
        .send(
            WireRequest::get("/ws")
                .with_header("Upgrade", "websocket")
                .with_header("Connection", "Upgrade"),
            RequestOptions::default(),
        )
        .await
        .unwrap();
    assert_eq!(upg_rec.metrics.status_code, Some(101));

    let upgraded = upg_conn.into_upgraded_stream().await.unwrap();
    assert_eq!(upgraded.response.status_code, Some(101));
    assert_eq!(&upgraded.leftover[..], b"FRAME_BYTES");

    srv.await.unwrap();
}

/// 4. End-to-end HTTPS with custom root cert, SNI override, and gzip decompression-bomb cap.
#[tokio::test]
async fn https_sni_override_and_decompression_bomb_cap() {
    let cert = rcgen::generate_simple_self_signed(vec!["secure.local.test".into()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let cert_pem = cert.cert.pem().into_bytes();
    let key_der = PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(sock).await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = tls.read(&mut buf).await.unwrap();

        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&vec![b'Z'; 100_000]).unwrap();
        let gz = enc.finish().unwrap();

        let header = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            gz.len()
        );
        tls.write_all(header.as_bytes()).await.unwrap();
        tls.write_all(&gz).await.unwrap();
        tls.flush().await.unwrap();
    });

    let engine = HttpEngineBuilder::new().build().unwrap();
    let target = Target::https("app.local.test", addr.port())
        .with_resolve_override(addr)
        .with_sni_override("secure.local.test");

    let opts = RequestOptions {
        tls_profile: Some(tls_profile_with_root_pem(cert_pem)),
        max_response_body_bytes: Some(512),
        max_decoded_body_bytes: Some(4096),
        ..RequestOptions::default()
    };

    let rec = engine
        .send(RequestPlan::new(target, WireRequest::get("/bomb")).with_options(opts))
        .await
        .unwrap();
    srv.await.unwrap();

    assert_eq!(rec.connection.protocol, Protocol::Http1_1);
    assert_eq!(
        rec.connection.tls.as_ref().unwrap().sni.as_deref(),
        Some("secure.local.test")
    );
    assert_eq!(rec.metrics.response_body_decoded_bytes, 4096);
    assert_eq!(rec.response.as_ref().unwrap().body.len(), 512);
    assert!(rec.metrics.body_truncated);
    assert!(rec
        .response
        .as_ref()
        .unwrap()
        .anomalies
        .iter()
        .any(|a| matches!(a, ParseAnomaly::DecompressionLimitExceeded { limit_bytes: 4096 })));
}

/// 5. Scope allowlist / excludes / SafetyClass ceiling enforced pre-send AND on redirect hops.
#[tokio::test]
async fn scope_guardrail_blocks_out_of_scope_redirect_and_safety_class() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        let _ = sock.read(&mut buf).await.unwrap();
        let resp = "HTTP/1.1 302 Found\r\nLocation: http://evil.external.test/steal\r\nContent-Length: 0\r\n\r\n";
        sock.write_all(resp.as_bytes()).await.unwrap();
        sock.flush().await.unwrap();
    });

    let guard = ScopeGuardrail::new(
        &[format!(r"^http://127\.0\.0\.1:{}/", addr.port())],
        &[r"/forbidden".into()],
        SafetyClass::Safe,
    )
    .unwrap();
    let engine = HttpEngineBuilder::new()
        .with_scope_guardrail(guard)
        .build()
        .unwrap();

    // Destructive class refused pre-send.
    let mut destructive_plan = RequestPlan::new(
        Target::http("127.0.0.1", addr.port()),
        WireRequest::delete("/item/1"),
    );
    destructive_plan.options.safety_class = SafetyClass::Destructive;
    assert!(matches!(
        engine.send(destructive_plan).await,
        Err(EngineError::SafetyClassExceeded { .. })
    ));

    // A redirect to an out-of-scope host isn't followed, and the response that asked for it is kept.
    let mut redir_plan = RequestPlan::new(
        Target::http("127.0.0.1", addr.port()),
        WireRequest::get("/bounce"),
    );
    redir_plan.options.redirects = RedirectPolicy::Follow {
        max_hops: 3,
        preserve_auth_cross_origin: false,
    };
    let kept = engine.send(redir_plan).await.unwrap();
    assert_eq!(kept.metrics.status_code, Some(302));
    assert!(kept.metrics.redirect_refused.is_some());

    srv.await.unwrap();
}

/// 6. HTTP/1.1 Last-Byte Sync across 20 sockets: verifies staging holds before release
/// and all 20 final bytes arrive together in a tight synchronized burst.
#[tokio::test]
async fn h1_last_byte_sync_20_sockets_tight_arrival_spread() {
    const N: usize = 20;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let staged_prefixes = Arc::new(AtomicUsize::new(0));
    let arrival_times = Arc::new(Mutex::new(Vec::<Instant>::with_capacity(N)));

    let staged_clone = staged_prefixes.clone();
    let arrivals_clone = arrival_times.clone();
    let srv = tokio::spawn(async move {
        let mut tasks = Vec::with_capacity(N);
        for _ in 0..N {
            let (mut sock, _) = listener.accept().await.unwrap();
            let staged_c = staged_clone.clone();
            let arrivals_c = arrivals_clone.clone();
            tasks.push(tokio::spawn(async move {
                let mut acc = Vec::with_capacity(256);
                let mut tmp = [0u8; 256];
                let mut counted_prefix = false;
                loop {
                    let n = sock.read(&mut tmp).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    acc.extend_from_slice(&tmp[..n]);
                    if !counted_prefix && acc.len() >= 10 && !acc.ends_with(b"\r\n\r\n") {
                        counted_prefix = true;
                        staged_c.fetch_add(1, Ordering::SeqCst);
                    }
                    if acc.ends_with(b"\r\n\r\n") {
                        arrivals_c.lock().await.push(Instant::now());
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                        sock.write_all(resp.as_bytes()).await.unwrap();
                        sock.flush().await.unwrap();
                        break;
                    }
                }
            }));
        }
        for t in tasks {
            t.await.unwrap();
        }
    });

    let engine = HttpEngineBuilder::new().build().unwrap();
    let mut gate = engine.batch(SyncStrategy::Http1LastByteSync {
        tail_bytes: 1,
        warmup_connections: true,
        disable_nagle_on_flush: true,
        inter_stage_delay: Duration::from_millis(20),
    });

    for i in 0..N {
        let plan = RequestPlan::new(
            Target::http("127.0.0.1", addr.port()).with_protocol(ProtocolPreference::Http1Only),
            WireRequest::get(format!("/race/{i}")),
        )
        .with_tag("slot", i.to_string());
        gate.queue(plan);
    }

    let prep = gate.prepare().await.unwrap();
    assert_eq!(prep.staged_count, N);
    // All 20 prefixes should have reached the server while still incomplete (no final byte yet).
    assert_eq!(staged_prefixes.load(Ordering::SeqCst), N);
    assert_eq!(arrival_times.lock().await.len(), 0);

    let result = gate.release().await.unwrap();
    srv.await.unwrap();

    assert_eq!(result.exchanges.len(), N);
    for (i, ex) in result.exchanges.iter().enumerate() {
        assert!(ex.error.is_none(), "item {i} failed: {:?}", ex.error);
        assert_eq!(ex.metrics.status_code, Some(200));
        assert_eq!(ex.attribution.extra.get("slot").map(String::as_str), Some(i.to_string().as_str()));
    }

    let times = arrival_times.lock().await;
    assert_eq!(times.len(), N);
    let min_t = *times.iter().min().unwrap();
    let max_t = *times.iter().max().unwrap();
    let server_arrival_spread = max_t.duration_since(min_t);

    // Local loopback synchronized release should land comfortably within 50ms even under CI jitter.
    assert!(
        result.send_spread < Duration::from_millis(50),
        "send_spread too wide: {:?}",
        result.send_spread
    );
    assert!(
        server_arrival_spread < Duration::from_millis(50),
        "server arrival spread too wide: {:?}",
        server_arrival_spread
    );
}
