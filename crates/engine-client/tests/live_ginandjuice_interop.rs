//! Live external HTTP/1.1 & HTTP/2 interoperability tests against PortSwigger's
//! public test site (`https://ginandjuice.shop`).
//!
//! Strictly benign, read-only (`GET`/`HEAD`), low-rate protocol tests:
//! - TLS 1.2/1.3 + ALPN `h2` negotiation and `Http2Profile::chrome()` wire compatibility
//! - Custom sans-IO HPACK/Huffman decoding, `SETTINGS`/`WINDOW_UPDATE`, pooled H2 reuse
//! - Forced HTTP/1.1 over TLS, keep-alive reuse, and RFC 9112 `HEAD` (non-zero `Content-Length`, 0 body bytes)
//! - Declarative multi-step `FlowSpec` with cookie jar, `QueryParam` binding, `ScopeGuardrail`,
//!   `SqliteSink`, and WASMS-canonical `HarSink` (with cookie redaction)
//! - Concurrent HTTP/2 batch execution and `ExchangeMetrics` / `TimingReport` verification
//!
//! All tests are marked `#[ignore]` so normal `cargo test --offline` remains hermetic.
//! Run explicitly with:
//! `cargo test -p engine-client --test live_ginandjuice_interop -- --ignored --nocapture`

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use engine_client::{
    ExchangeQueryFilter, FanoutSink, HarSink, HttpEngine, HttpEngineBuilder, MemorySink,
    SqliteSink, WasmsRedactionRules,
};
use engine_core::{
    ClientFingerprintProfile, CookieJarMode, EngineError, ExtractSource, ExtractTarget, Extractor,
    FlowSpec, FlowStep, InsertionPoint, JobState, LocatorStep, Protocol,
    ProtocolPreference, RatePolicy, RequestOptions, RequestPlan, SafetyClass, SafetyPolicy,
    ScanJobSpec, ScopeGuardrail, StepAction, StepBinding, SyncStrategy, Target, VarScope,
    WireRequest, WorkloadSpec, SCAN_IR_VERSION,
};

fn ginandjuice_target() -> Target {
    Target::https("ginandjuice.shop", 443)
}

fn polite_request(method: &str, path: impl Into<String>) -> WireRequest {
    let path_str = path.into();
    let req = match method {
        "HEAD" => WireRequest::head(path_str),
        _ => WireRequest::get(path_str),
    };
    req.with_header(
        "User-Agent",
        "Mozilla/5.0 (X11; Linux x86_64) http-engine-interop-test/0.1",
    )
    .with_header(
        "Accept",
        "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
    )
    .with_header("Accept-Encoding", "gzip, deflate, br")
}

fn chrome_h2_options() -> RequestOptions {
    RequestOptions {
        protocol: Some(ProtocolPreference::Auto),
        client_fingerprint: Some(ClientFingerprintProfile::chrome()),
        ..Default::default()
    }
}

/// 1. Real-world HTTPS TLS + ALPN `h2` interoperability with `Http2Profile::chrome()`,
///    gzip/brotli body decoding, pooled H2 reuse, and `HEAD /` (405) framing.
#[tokio::test]
#[ignore = "live external interoperability test against https://ginandjuice.shop"]
async fn ginandjuice_h2_tls_alpn_chrome_profile_and_pool_reuse() {
    let engine = HttpEngineBuilder::new().build().unwrap();
    let target = ginandjuice_target();
    let opts = chrome_h2_options();

    // First request: cold TLS + ALPN h2 handshake.
    let mut plan1 = RequestPlan::new(target.clone(), polite_request("GET", "/"));
    plan1.options = opts.clone();
    let rec1 = engine.send(plan1).await.expect("GET / over H2 failed");
    let resp1 = rec1.response.as_ref().expect("missing response for GET /");

    println!(
        "[H2 GET /] proto={:?} status={:?} reused={} wire={}B decoded={}B dns={:?} tcp={:?} tls={:?} ttfb={:?} total={:?}",
        rec1.metrics.protocol,
        resp1.status_code,
        rec1.metrics.connection_reused,
        rec1.metrics.response_body_wire_bytes,
        rec1.metrics.response_body_decoded_bytes,
        rec1.metrics.timings.dns,
        rec1.metrics.timings.tcp_connect,
        rec1.metrics.timings.tls_handshake,
        rec1.metrics.timings.ttfb,
        rec1.metrics.timings.total,
    );

    assert_eq!(rec1.metrics.protocol, Protocol::Http2);
    assert_eq!(resp1.status_code, Some(200));
    assert!(!rec1.metrics.connection_reused);
    assert!(rec1.metrics.timings.tls_handshake.is_some());
    assert!(rec1.metrics.timings.ttfb.is_some());
    assert!(rec1.metrics.structure_hash.is_some());

    let body1 = resp1.body_text_lossy();
    assert!(
        body1.to_ascii_lowercase().contains("gin") && body1.to_ascii_lowercase().contains("juice"),
        "unexpected home page body (len={}): {:?}",
        body1.len(),
        &body1[..body1.len().min(300)]
    );
    assert!(
        resp1
            .headers
            .iter()
            .any(|h| h.name_eq_ignore_ascii_case(b"set-cookie")),
        "expected Set-Cookie header on GET /"
    );

    // Second request: should reuse the pooled HTTP/2 connection!
    let mut plan2 = RequestPlan::new(target.clone(), polite_request("GET", "/catalog"));
    plan2.options = opts.clone();
    let rec2 = engine
        .send(plan2)
        .await
        .expect("GET /catalog over H2 failed");
    let resp2 = rec2
        .response
        .as_ref()
        .expect("missing response for GET /catalog");

    println!(
        "[H2 GET /catalog] proto={:?} status={:?} reused={} wire={}B decoded={}B ttfb={:?} total={:?}",
        rec2.metrics.protocol,
        resp2.status_code,
        rec2.metrics.connection_reused,
        rec2.metrics.response_body_wire_bytes,
        rec2.metrics.response_body_decoded_bytes,
        rec2.metrics.timings.ttfb,
        rec2.metrics.timings.total,
    );

    assert_eq!(rec2.metrics.protocol, Protocol::Http2);
    assert_eq!(resp2.status_code, Some(200));
    assert!(
        rec2.metrics.connection_reused,
        "expected second H2 request to reuse pooled connection"
    );
    assert!(resp2.body_text_lossy().contains("productId="));

    // Third request: HEAD / returns 405 Method Not Allowed with Content-Length: 20 and empty body.
    let mut plan3 = RequestPlan::new(target, polite_request("HEAD", "/"));
    plan3.options = opts;
    let rec3 = engine.send(plan3).await.expect("HEAD / over H2 failed");
    let resp3 = rec3
        .response
        .as_ref()
        .expect("missing response for HEAD /");
    println!(
        "[H2 HEAD /] proto={:?} status={:?} reused={} body_len={} total={:?}",
        rec3.metrics.protocol,
        resp3.status_code,
        rec3.metrics.connection_reused,
        resp3.body.len(),
        rec3.metrics.timings.total,
    );
    assert_eq!(rec3.metrics.protocol, Protocol::Http2);
    assert_eq!(resp3.status_code, Some(405));
    assert!(rec3.metrics.connection_reused);
}

/// 2. Forced HTTP/1.1 over TLS: verifies chunked/compressed decoding, RFC 9112 `HEAD`
///    handling (405 with `Content-Length: 20` and 0 body bytes), and keep-alive reuse after `HEAD`.
#[tokio::test]
#[ignore = "live external interoperability test against https://ginandjuice.shop"]
async fn ginandjuice_h1_tls_keepalive_and_head_no_body() {
    let engine = HttpEngineBuilder::new().build().unwrap();
    let target = ginandjuice_target();

    let h1_opts = RequestOptions {
        protocol: Some(ProtocolPreference::Http1Only),
        ..Default::default()
    };

    // 1) GET / over TLS + HTTP/1.1
    let mut plan1 = RequestPlan::new(target.clone(), polite_request("GET", "/"));
    plan1.options = h1_opts.clone();
    let rec1 = engine.send(plan1).await.expect("H1 GET / failed");
    let resp1 = rec1.response.as_ref().unwrap();
    println!(
        "[H1 GET /] proto={:?} status={:?} reused={} wire={}B decoded={}B total={:?}",
        rec1.metrics.protocol,
        resp1.status_code,
        rec1.metrics.connection_reused,
        rec1.metrics.response_body_wire_bytes,
        rec1.metrics.response_body_decoded_bytes,
        rec1.metrics.timings.total,
    );
    assert_eq!(rec1.metrics.protocol, Protocol::Http1_1);
    assert_eq!(resp1.status_code, Some(200));
    assert!(resp1.body_text_lossy().to_ascii_lowercase().contains("gin"));

    // 2) HEAD / over the SAME keep-alive connection: must NOT hang reading 20 body bytes!
    let mut plan2 = RequestPlan::new(target.clone(), polite_request("HEAD", "/"));
    plan2.options = h1_opts.clone();
    let rec2 = engine.send(plan2).await.expect("H1 HEAD / failed");
    let resp2 = rec2.response.as_ref().unwrap();
    println!(
        "[H1 HEAD /] proto={:?} status={:?} reused={} body_len={} total={:?}",
        rec2.metrics.protocol,
        resp2.status_code,
        rec2.metrics.connection_reused,
        resp2.body.len(),
        rec2.metrics.timings.total,
    );
    assert_eq!(rec2.metrics.protocol, Protocol::Http1_1);
    assert_eq!(resp2.status_code, Some(405));
    assert_eq!(resp2.body.len(), 0);
    assert!(rec2.metrics.connection_reused);

    // 3) Follow-up GET /catalog on the same keep-alive stream to prove framing stayed synchronized!
    let mut plan3 = RequestPlan::new(target, polite_request("GET", "/catalog"));
    plan3.options = h1_opts;
    let rec3 = engine
        .send(plan3)
        .await
        .expect("H1 GET /catalog after HEAD failed");
    let resp3 = rec3.response.as_ref().unwrap();
    println!(
        "[H1 GET /catalog] proto={:?} status={:?} reused={} decoded={}B total={:?}",
        rec3.metrics.protocol,
        resp3.status_code,
        rec3.metrics.connection_reused,
        rec3.metrics.response_body_decoded_bytes,
        rec3.metrics.timings.total,
    );
    assert_eq!(rec3.metrics.protocol, Protocol::Http1_1);
    assert_eq!(resp3.status_code, Some(200));
    assert!(rec3.metrics.connection_reused);
    assert!(resp3.body_text_lossy().contains("productId="));
}

/// 3. Declarative multi-step `FlowSpec` with `ScopeGuardrail`, polite rate limiting,
///    cookie jar carryover, regex extraction -> `QueryParam` binding, and `SqliteSink` + `HarSink`.
#[tokio::test]
#[ignore = "live external interoperability test against https://ginandjuice.shop"]
async fn ginandjuice_flow_catalog_to_product_scope_and_sinks() {
    let scope = ScopeGuardrail::new(
        &[r"^https://ginandjuice\.shop/".into()],
        &[r"/admin".into()],
        SafetyClass::Safe,
    )
    .unwrap();

    let engine = HttpEngineBuilder::new()
        .with_scope_guardrail(scope)
        .build()
        .unwrap();

    // Verify ScopeGuardrail rejects out-of-scope target locally (no network call).
    let blocked = engine
        .send(RequestPlan::new(
            Target::https("example.com", 443),
            WireRequest::get("/"),
        ))
        .await;
    assert!(
        matches!(blocked, Err(EngineError::ScopeBlocked { .. })),
        "expected ScopeBlocked for out-of-scope host, got {blocked:?}"
    );

    let target = ginandjuice_target();
    let flow = FlowSpec {
        initial_vars: BTreeMap::new(),
        cookie_jar: CookieJarMode::PerRun,
        iterate_payloads: None,
        baseline: None,
        max_steps_per_run: 8,
        steps: vec![
            FlowStep {
                id: "list_catalog".into(),
                session_slot: None,
                action: StepAction::Send {
                    plan: RequestPlan::new(target.clone(), polite_request("GET", "/catalog")),
                    bindings: Vec::new(),
                    pin_connection_alias: None,
                },
                extract: vec![Extractor {
                    name: "product_id".into(),
                    scope: VarScope::StepOutput,
                    source: ExtractSource::Regex {
                        target: ExtractTarget::Body,
                        pattern: r"productId=(\d+)".into(),
                        group: 1,
                    },
                    transforms: Vec::new(),
                    required: true,
                    default: None,
                }],
                transitions: Vec::new(),
            },
            FlowStep {
                id: "view_product".into(),
                session_slot: None,
                action: StepAction::Send {
                    plan: RequestPlan::new(
                        target,
                        polite_request("GET", "/catalog/product?productId=0"),
                    ),
                    bindings: vec![StepBinding {
                        target: InsertionPoint::simple(
                            "productId",
                            LocatorStep::QueryParam {
                                name: "productId".into(),
                                occurrence: Some(0),
                            },
                        ),
                        value_expr: "{$steps.list_catalog.product_id}".into(),
                    }],
                    pin_connection_alias: None,
                },
                extract: Vec::new(),
                transitions: Vec::new(),
            },
        ],
        teardown: Vec::new(),
    };

    let tmp_dir = std::env::temp_dir().join(format!(
        "http_engine_ginandjuice_{}",
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    std::fs::create_dir_all(&tmp_dir).unwrap();
    let sqlite_path = tmp_dir.join("exchanges.sqlite");
    let har_path = tmp_dir.join("exchanges.har.jsonl");

    let mem_sink = Arc::new(MemorySink::new());
    let sqlite_sink = Arc::new(SqliteSink::open(&sqlite_path).unwrap());
    let har_sink = Arc::new(
        HarSink::open(
            &har_path,
            Some(WasmsRedactionRules {
                all_cookies: true,
                headers: vec!["Authorization".into()],
                query_params: Vec::new(),
            }),
            "live_ginandjuice_interop",
        )
        .unwrap(),
    );
    let fanout = Arc::new(FanoutSink::new(vec![
        mem_sink.clone(),
        sqlite_sink.clone(),
        har_sink.clone(),
    ]));

    let spec = ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "ginandjuice-catalog-flow".into(),
        metadata: BTreeMap::new(),
        session_slots: Vec::new(),
        payload_sets: BTreeMap::new(),
        workload: WorkloadSpec::Flow(flow),
        execution: Default::default(),
        rate: RatePolicy {
            requests_per_second: Some(2.0),
            max_concurrency: 1,
            jitter: Duration::ZERO,
            auto_tune: None,
        },
        safety: SafetyPolicy::default(),
        triggers: Vec::new(),
        retention: Default::default(),
    };

    let handle = engine.start_job(spec, fanout).await.unwrap();
    let summary = tokio::time::timeout(Duration::from_secs(30), handle.wait())
        .await
        .expect("flow job timed out")
        .expect("flow job failed");
    let job_id = summary.job_id;

    println!(
        "[FLOW] state={:?} completed={} failed={}",
        summary.final_state, summary.completed, summary.failed
    );
    assert_eq!(summary.final_state, JobState::Completed);
    assert_eq!(summary.completed, 2);
    assert_eq!(summary.failed, 0);

    let recs = mem_sink.records_snapshot();
    assert_eq!(recs.len(), 2);
    assert_eq!(recs[0].response.as_ref().unwrap().status_code, Some(200));
    assert_eq!(recs[1].response.as_ref().unwrap().status_code, Some(200));

    // Verify step 2 actually substituted a real numeric productId and carried the session cookie.
    let step2_target = match &recs[1].request.request {
        WireRequest::Structured {
            target, headers, ..
        } => {
            let has_cookie = headers
                .iter()
                .any(|h| h.name_eq_ignore_ascii_case(b"cookie"));
            assert!(
                has_cookie,
                "expected PerRun cookie jar to forward session cookie to step 2"
            );
            String::from_utf8_lossy(target).into_owned()
        }
        other => panic!("unexpected wire variant: {other:?}"),
    };
    println!("[FLOW step2] target={step2_target}");
    assert!(
        step2_target.starts_with("/catalog/product?productId=")
            && !step2_target.ends_with("productId=0"),
        "expected extracted productId in step 2 target, got {step2_target}"
    );

    // Verify SQLite sink queryability.
    let rows = sqlite_sink
        .query_summaries(&ExchangeQueryFilter {
            job_id: Some(job_id.prefixed()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.status_code == Some(200)));

    // Verify HAR sink wrote 2 canonical WASMS HAR JSON lines with cookies redacted.
    let har_text = std::fs::read_to_string(&har_path).unwrap();
    let har_lines: Vec<&str> = har_text.lines().collect();
    assert_eq!(har_lines.len(), 2);
    let har0: serde_json::Value = serde_json::from_str(har_lines[0]).unwrap();
    assert!(har0["hash"].as_str().unwrap().starts_with("sha256:"));
    assert_eq!(har0["entry"]["response"]["status"], 200);
    assert!(
        !har0["redactions"].as_array().unwrap().is_empty(),
        "expected Set-Cookie to be redacted in HAR output"
    );

    let _ = std::fs::remove_dir_all(&tmp_dir);
}

/// 4. Small concurrent HTTP/2 batch across 3 public pages (`/`, `/catalog`, `/blog`),
///    verifying multiplexing, metrics (`body_sha256`, `simhash`, `structure_hash`), and zero errors.
#[tokio::test]
#[ignore = "live external interoperability test against https://ginandjuice.shop"]
async fn ginandjuice_h2_concurrent_batch_and_metrics_consistency() {
    let engine = HttpEngineBuilder::new().build().unwrap();
    let target = ginandjuice_target();

    let paths = ["/", "/catalog", "/blog"];
    let mut batch = engine.batch(SyncStrategy::Concurrent { max_in_flight: 3 });
    for p in paths {
        batch.queue(RequestPlan::new(target.clone(), polite_request("GET", p)));
    }
    batch.prepare().await.expect("batch prepare failed");
    let result = batch.release().await.expect("concurrent H2 batch failed");

    assert_eq!(result.exchanges.len(), 3);
    let mut hashes = Vec::new();
    for (path, rec) in paths.iter().zip(result.exchanges.iter()) {
        let resp = rec.response.as_ref().expect("missing response in batch");
        println!(
            "[BATCH {path}] proto={:?} status={:?} reused={} decoded={}B lines={} words={} struct={:?} total={:?}",
            rec.metrics.protocol,
            resp.status_code,
            rec.metrics.connection_reused,
            rec.metrics.response_body_decoded_bytes,
            rec.metrics.response_line_count,
            rec.metrics.response_word_count,
            rec.metrics.structure_hash,
            rec.metrics.timings.total,
        );
        assert_eq!(rec.metrics.protocol, Protocol::Http2);
        assert_eq!(resp.status_code, Some(200));
        assert!(rec.metrics.response_body_decoded_bytes > 500);
        assert_ne!(rec.metrics.body_simhash, 0);
        hashes.push(rec.metrics.body_sha256);
    }

    // All three distinct pages must have distinct body hashes.
    assert_ne!(hashes[0], hashes[1]);
    assert_ne!(hashes[1], hashes[2]);
    assert_ne!(hashes[0], hashes[2]);
}
