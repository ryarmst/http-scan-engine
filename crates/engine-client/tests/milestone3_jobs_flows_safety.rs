use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use engine_client::{
    exchange_to_wasms_har, header_placement, ExchangeQueryFilter, FanoutSink, HttpEngine,
    HttpEngineBuilder, MemorySink, ScanContext, ScanProgram, SqliteSink, WasmsRedactionRules,
};
use engine_core::{
    Attribution, BaselinePolicy, CombinatorMode, CookieJarMode, Criterion, CriterionKind,
    EngineError, EngineEvent, ExtractSource, ExtractTarget, Extractor, FlowSpec, FlowStep,
    InsertionPoint, JobState, LatencyDriftRule, LatencyStat, LocatorStep, PayloadIterationSpec,
    PayloadSource, RatePolicy, RequestPlan, SafetyPolicy, ScanJobSpec,
    SessionSlotSpec, SessionSlotUpdate, SessionVerifyCheck, SlotConnectionAffinity, StepAction,
    StepBinding, SyncStrategy, Target, TemplateTarget, TransitionAction, TransitionRule,
    ValueTransform, VarScope, WireRequest, WorkloadSpec, SCAN_IR_VERSION,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_http_router<F>(handler: F) -> std::net::SocketAddr
where
    F: Fn(String, String) -> (u16, Vec<(String, String)>, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);

    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let h = handler.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                loop {
                    let Ok(n) = sock.read(&mut buf).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let raw = String::from_utf8_lossy(&buf[..n]).into_owned();
                    let first_line = raw.lines().next().unwrap_or("").to_string();
                    let path = first_line
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/")
                        .to_string();
                    let (status, extra_hdrs, body) = h(path, raw);
                    let mut resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n",
                        body.len()
                    );
                    for (k, v) in extra_hdrs {
                        resp.push_str(&format!("{k}: {v}\r\n"));
                    }
                    resp.push_str("\r\n");
                    resp.push_str(&body);
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                    let _ = sock.flush().await;
                }
            });
        }
    });

    addr
}

/// 1. SessionSlot with `verify_session` distinguishes expected 403 authorization denials
/// from genuine 401 session expiry, pauses ONLY the expired slot, and transparently retries
/// after `update_session_slot`.
#[tokio::test]
async fn session_slot_verify_prevents_false_pause_and_retries_on_real_expiry() {
    let token_expired = Arc::new(AtomicBool::new(false));
    let expired_srv = token_expired.clone();

    let addr = spawn_http_router(move |path, raw| {
        let has_fresh = raw.contains("Authorization: Bearer fresh-tok");
        let has_old = raw.contains("Authorization: Bearer old-tok");

        if path == "/me" {
            if has_fresh || (has_old && !expired_srv.load(Ordering::SeqCst)) {
                return (200, vec![], r#"{"user":"alice"}"#.into());
            }
            return (401, vec![], r#"{"error":"expired"}"#.into());
        }
        if path == "/orders/other" {
            // Expected IDOR denial: 403 while session is STILL valid!
            return (403, vec![], r#"{"error":"forbidden"}"#.into());
        }
        if path == "/orders/expire-now" {
            // Simulate token expiring on first hit with old token; succeeds once refreshed!
            if !has_fresh {
                expired_srv.store(true, Ordering::SeqCst);
                return (401, vec![], r#"{"error":"token_expired"}"#.into());
            }
            return (200, vec![], r#"{"order":"ok-after-refresh"}"#.into());
        }
        (200, vec![], "ok".into())
    })
    .await;

    let engine = HttpEngineBuilder::new().build().unwrap();
    let target = Target::http("127.0.0.1", addr.port());

    let slot = SessionSlotSpec {
        slot_id: "alice".into(),
        state_id: Some("st_alice".into()),
        placements: vec![header_placement(b"Authorization", "Bearer old-tok")],
        vars: BTreeMap::new(),
        cookie_jar: true,
        connection_affinity: SlotConnectionAffinity::Pooled,
        expires_after_secs: None,
        refresh_margin_secs: None,
        suspect_expired: vec![Criterion {
            kind: CriterionKind::Simple,
            context: None,
            condition: "$statusCode == 401 || $statusCode == 403".into(),
        }],
        verify_session: Some(SessionVerifyCheck {
            request: RequestPlan::new(target.clone(), WireRequest::get("/me")),
            valid_criteria: vec![Criterion {
                kind: CriterionKind::Simple,
                context: None,
                condition: "$statusCode == 200".into(),
            }],
        }),
        max_auth_retries: 2,
    };

    let mut req1 = RequestPlan::new(target.clone(), WireRequest::get("/orders/other"));
    req1.options.session_slot = Some("alice".into());
    let mut req2 = RequestPlan::new(target.clone(), WireRequest::get("/orders/expire-now"));
    req2.options.session_slot = Some("alice".into());

    let spec = ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "auth-slot-test".into(),
        metadata: BTreeMap::new(),
        session_slots: vec![slot],
        payload_sets: BTreeMap::new(),
        workload: WorkloadSpec::Requests {
            items: vec![req1, req2],
        },
        execution: Default::default(),
        rate: RatePolicy::default().with_max_concurrency(1),
        safety: SafetyPolicy::disabled(),
        triggers: Vec::new(),
        retention: Default::default(),
    };

    let sink = Arc::new(MemorySink::new());
    let handle = engine.start_job(spec, sink.clone()).await.unwrap();
    let mut events = handle.subscribe();

    // Wait for `SlotAuthExpired` (should fire ONLY for `/orders/expire-now`, NOT `/orders/other`!).
    let saw_expired = loop {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("timed out waiting for SlotAuthExpired"),
            ev = events.recv() => {
                if let Ok(EngineEvent::SlotAuthExpired { slot_id, state_id, .. }) = ev {
                    assert_eq!(slot_id, "alice");
                    assert_eq!(state_id.as_deref(), Some("st_alice"));
                    handle
                        .update_session_slot(
                            "alice",
                            SessionSlotUpdate {
                                placements: Some(vec![header_placement(
                                    b"Authorization",
                                    "Bearer fresh-tok",
                                )]),
                                ..Default::default()
                            },
                            true,
                        )
                        .await
                        .unwrap();
                    break true;
                }
            }
        }
    };

    let summary = handle.wait().await.unwrap();
    assert!(saw_expired);
    assert_eq!(summary.final_state, JobState::Completed);

    let recs = sink.records_snapshot();
    assert_eq!(recs.len(), 2, "expected 2 recorded exchanges (held 401 retried cleanly)");
    // First exchange: 403 denial recorded normally without false pause!
    assert_eq!(recs[0].metrics.status_code, Some(403));
    // Second exchange: succeeded after refresh retry!
    assert_eq!(recs[1].metrics.status_code, Some(200));
    assert_eq!(
        recs[1].response.as_ref().unwrap().body_text_lossy(),
        r#"{"order":"ok-after-refresh"}"#
    );
}

/// 2. Stateful `FlowSpec`: CSRF fetch -> regex extract + Uppercase transform ->
/// conditional Goto retry on 403 -> success -> guaranteed `teardown`.
#[tokio::test]
async fn stateful_flow_csrf_extract_transform_goto_retry_and_teardown() {
    let submit_attempts = Arc::new(AtomicUsize::new(0));
    let cleanups = Arc::new(AtomicUsize::new(0));
    let sub_c = submit_attempts.clone();
    let cln_c = cleanups.clone();

    let addr = spawn_http_router(move |path, raw| {
        if path == "/form" {
            return (
                200,
                vec![("Set-Cookie".into(), "sid=s123; Path=/".into())],
                r#"<form><input name="_csrf" value="tok_42"></form>"#.into(),
            );
        }
        if path == "/submit" {
            let attempt = sub_c.fetch_add(1, Ordering::SeqCst);
            assert!(raw.contains("Cookie: sid=s123"));
            assert!(raw.contains("X-CSRF: TOK_42"));
            if attempt == 0 {
                // First attempt rejected -> flow should Goto fetch_csrf and retry!
                return (403, vec![], "stale_csrf".into());
            }
            return (200, vec![], "submitted_ok".into());
        }
        if path == "/cleanup" {
            cln_c.fetch_add(1, Ordering::SeqCst);
            return (200, vec![], "cleaned".into());
        }
        (404, vec![], "nope".into())
    })
    .await;

    let engine = HttpEngineBuilder::new().build().unwrap();
    let target = Target::http("127.0.0.1", addr.port());

    let flow = FlowSpec {
        initial_vars: BTreeMap::new(),
        cookie_jar: CookieJarMode::PerRun,
        iterate_payloads: Some(PayloadIterationSpec {
            payload_set_ref: "items".into(),
            var_name: "item".into(),
        }),
        baseline: None,
        max_steps_per_run: 16,
        steps: vec![
            FlowStep {
                id: "fetch_csrf".into(),
                session_slot: None,
                action: StepAction::Send {
                    plan: RequestPlan::new(target.clone(), WireRequest::get("/form")),
                    bindings: Vec::new(),
                    pin_connection_alias: None,
                },
                extract: vec![Extractor {
                    name: "csrf".into(),
                    scope: VarScope::StepOutput,
                    source: ExtractSource::Regex {
                        target: ExtractTarget::Body,
                        pattern: r#"value="([^"]+)""#.into(),
                        group: 1,
                    },
                    transforms: vec![ValueTransform::Uppercase],
                    required: true,
                    default: None,
                }],
                transitions: Vec::new(),
            },
            FlowStep {
                id: "submit".into(),
                session_slot: None,
                action: StepAction::Send {
                    plan: RequestPlan::new(
                        target.clone(),
                        WireRequest::post("/submit").with_body(r#"{"item":"PLACEHOLDER"}"#),
                    ),
                    bindings: vec![
                        StepBinding {
                            target: InsertionPoint::simple(
                                "csrf-hdr",
                                LocatorStep::HeaderValue {
                                    name: Bytes::from_static(b"X-CSRF"),
                                    occurrence: None,
                                },
                            ),
                            value_expr: "{$steps.fetch_csrf.csrf}".into(),
                        },
                        StepBinding {
                            target: InsertionPoint::simple(
                                "item-body",
                                LocatorStep::JsonPointer {
                                    pointer: "/item".into(),
                                },
                            ),
                            value_expr: "{$payload.item}".into(),
                        },
                    ],
                    pin_connection_alias: None,
                },
                extract: Vec::new(),
                transitions: vec![TransitionRule {
                    when: vec![Criterion {
                        kind: CriterionKind::Simple,
                        context: None,
                        condition: "$statusCode == 403".into(),
                    }],
                    action: TransitionAction::Goto {
                        step_id: "fetch_csrf".into(),
                    },
                }],
            },
        ],
        teardown: vec![FlowStep {
            id: "cleanup".into(),
            session_slot: None,
            action: StepAction::Send {
                plan: RequestPlan::new(target.clone(), WireRequest::post("/cleanup")),
                bindings: Vec::new(),
                pin_connection_alias: None,
            },
            extract: Vec::new(),
            transitions: Vec::new(),
        }],
    };

    let mut payload_sets = BTreeMap::new();
    payload_sets.insert(
        "items".into(),
        PayloadSource::Inline {
            sha256: None,
            items: vec!["alpha".into(), "beta".into()],
        },
    );

    let spec = ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "csrf-flow-test".into(),
        metadata: BTreeMap::new(),
        session_slots: Vec::new(),
        payload_sets,
        workload: WorkloadSpec::Flow(flow),
        execution: Default::default(),
        rate: RatePolicy::default(),
        safety: SafetyPolicy::disabled(),
        triggers: Vec::new(),
        retention: Default::default(),
    };

    let sink = Arc::new(MemorySink::new());
    let handle = engine.start_job(spec, sink.clone()).await.unwrap();
    let summary = handle.wait().await.unwrap();

    assert_eq!(summary.final_state, JobState::Completed);
    // Iteration 1 retried once (2 submits), iteration 2 succeeded first try (1 submit) = 3 submits.
    assert_eq!(submit_attempts.load(Ordering::SeqCst), 3);
    // Teardown ran once per iteration = 2 cleanups.
    assert_eq!(cleanups.load(Ordering::SeqCst), 2);
}

/// 3. Safe-Scan Health Monitor: ignores `expected_delay` requests, pauses on real
/// latency drift with `SafetyAlert`, and finishes cleanly after `handle.resume()`.
#[tokio::test]
async fn safe_scan_latency_drift_pauses_and_resumes_cleanly() {
    let slow_mode = Arc::new(AtomicBool::new(true));
    let slow_c = slow_mode.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let sc = slow_c.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let Ok(n) = sock.read(&mut buf).await else {
                        break;
                    };
                    if n == 0 {
                        break;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req.lines().next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/");
                    if path == "/intentional-delay" {
                        tokio::time::sleep(Duration::from_millis(80)).await;
                    } else if path == "/trigger-slow" && sc.load(Ordering::SeqCst) {
                        tokio::time::sleep(Duration::from_millis(80)).await;
                    }
                    let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                    let _ = sock.flush().await;
                }
            });
        }
    });

    let engine = HttpEngineBuilder::new().build().unwrap();
    let target = Target::http("127.0.0.1", addr.port());

    let mut items = Vec::new();
    // 5 fast baseline requests
    for _ in 0..5 {
        let mut p = RequestPlan::new(target.clone(), WireRequest::get("/fast"));
        p.options.baseline_key = Some("ep-1".into());
        items.push(p);
    }
    // 1 intentional delay request (must NOT trip drift!)
    let mut delayed = RequestPlan::new(target.clone(), WireRequest::get("/intentional-delay"));
    delayed.options.baseline_key = Some("ep-1".into());
    delayed.options.expected_delay = Some(Duration::from_millis(80));
    items.push(delayed);

    // 8 slow degraded requests that WILL trip latency_drift pause
    for _ in 0..8 {
        let mut p = RequestPlan::new(target.clone(), WireRequest::get("/trigger-slow"));
        p.options.baseline_key = Some("ep-1".into());
        items.push(p);
    }

    let safety = SafetyPolicy {
        enabled: true,
        baseline_samples: 5,
        window_size: 10,
        latency_drift: Some(LatencyDriftRule {
            throttle_multiplier: 2.0,
            pause_multiplier: 3.0,
            min_absolute_increase_ms: 40,
            metric: LatencyStat::P50,
        }),
        ..SafetyPolicy::safe_default()
    };

    let spec = ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "drift-pause-test".into(),
        metadata: BTreeMap::new(),
        session_slots: Vec::new(),
        payload_sets: BTreeMap::new(),
        workload: WorkloadSpec::Requests { items },
        execution: Default::default(),
        rate: RatePolicy::default().with_max_concurrency(1),
        safety,
        triggers: Vec::new(),
        retention: Default::default(),
    };

    let sink = Arc::new(MemorySink::new());
    let handle = engine.start_job(spec, sink.clone()).await.unwrap();
    let mut events = handle.subscribe();

    let paused_by_drift = loop {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("timed out waiting for latency_drift pause"),
            ev = events.recv() => {
                if let Ok(EngineEvent::SafetyAlert { rule, action_taken, .. }) = ev {
                    if rule == "latency_drift" && action_taken == "paused" {
                        slow_mode.store(false, Ordering::SeqCst);
                        handle.resume().await.unwrap();
                        break true;
                    }
                }
            }
        }
    };

    let summary = handle.wait().await.unwrap();
    assert!(paused_by_drift);
    assert_eq!(summary.final_state, JobState::Completed);
    assert_eq!(summary.completed, 14);
}

/// 4. `MultiTemplated` + Content-Addressed `PayloadStore` + `BaselinePolicy` +
/// `SqliteSink` indexed queries/checkpoints + canonical WASMS HAR 1.2 export & redaction.
#[tokio::test]
async fn multi_templated_sqlite_sink_har_export_and_checkpoints() {
    let addr = spawn_http_router(|path, _raw| {
        if path.contains("999") {
            (500, vec![], r#"{"error":"overflow"}"#.into())
        } else {
            (200, vec![], format!(r#"{{"path":"{path}"}}"#))
        }
    })
    .await;

    let engine = HttpEngineBuilder::new().build().unwrap();
    let (payload_sha, count) = engine
        .payload_store()
        .put(vec!["1".into(), "2".into(), "999".into()])
        .await;
    assert_eq!(count, 3);

    let target = Target::http("127.0.0.1", addr.port());
    let mut base = RequestPlan::new(
        target,
        WireRequest::get("/orders?id=10").with_header("Authorization", "Bearer secret-xyz"),
    );
    base.attribution = Attribution {
        interaction_id: Some("int_orders_get".into()),
        state_id: Some("st_alice".into()),
        ..Default::default()
    };

    let mut payload_sets = BTreeMap::new();
    payload_sets.insert(
        "ints".into(),
        PayloadSource::ContentAddressed {
            sha256: payload_sha,
        },
    );

    let spec = ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "sqlite-multi-test".into(),
        metadata: BTreeMap::new(),
        session_slots: Vec::new(),
        payload_sets,
        workload: WorkloadSpec::MultiTemplated {
            targets: vec![TemplateTarget {
                base,
                insertion_points: vec![InsertionPoint::simple(
                    "id",
                    LocatorStep::QueryParam {
                        name: "id".into(),
                        occurrence: None,
                    },
                )
                .with_parameter_name("orderId")],
                payload_set_refs: vec!["ints".into()],
                attack_mode: CombinatorMode::Sniper,
            }],
            baseline: Some(BaselinePolicy {
                initial_samples: 1,
                every_n_requests: Some(2),
            }),
        },
        execution: Default::default(),
        rate: RatePolicy::default().with_max_concurrency(4),
        safety: SafetyPolicy::disabled(),
        triggers: Vec::new(),
        retention: Default::default(),
    };

    let sqlite = Arc::new(SqliteSink::open_in_memory().unwrap());
    let mem = Arc::new(MemorySink::new());
    let fanout = Arc::new(FanoutSink::new(vec![sqlite.clone(), mem.clone()]));

    let handle = engine.start_job(spec.clone(), fanout).await.unwrap();
    let job_id = handle.id();
    let summary = handle.wait().await.unwrap();

    // 1 initial baseline + 3 payloads + 1 periodic baseline (after 2nd payload) = 5 exchanges.
    assert_eq!(summary.completed, 5);
    assert_eq!(sqlite.count_for_job(&job_id.prefixed()).unwrap(), 5);

    let baselines = sqlite
        .query_summaries(&ExchangeQueryFilter {
            job_id: Some(job_id.prefixed()),
            is_baseline: Some(true),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(baselines.len(), 2);

    let errors = sqlite
        .query_summaries(&ExchangeQueryFilter {
            job_id: Some(job_id.prefixed()),
            status_code: Some(500),
            interaction_id: Some("int_orders_get".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(errors.len(), 1);
    assert_eq!(errors[0].parameter_name.as_deref(), Some("orderId"));

    // Verify full ExchangeRecord retrieval + canonical WASMS HAR 1.2 hashing & redaction.
    let rec0 = sqlite.get_exchange(&baselines[0].exchange_id).unwrap().unwrap();
    let rec1 = sqlite.get_exchange(&baselines[1].exchange_id).unwrap().unwrap();
    let har0 = exchange_to_wasms_har(&rec0, Some(&WasmsRedactionRules::standard_credentials()), "http-engine");
    let har1 = exchange_to_wasms_har(&rec1, Some(&WasmsRedactionRules::standard_credentials()), "http-engine");
    // Two identical exchanges with different timestamps MUST produce the exact same WASMS sha256 hash!
    assert_eq!(har0.hash, har1.hash);
    assert_eq!(har0.redactions.len(), 1);
    assert_eq!(har0.redactions[0].name, "Authorization");

    // Verify SQLite checkpoint persistence.
    let spec_json = serde_json::to_string(&spec).unwrap();
    sqlite
        .save_checkpoint(job_id, &spec.name, "completed", 5, &spec_json)
        .unwrap();
    let (st, seq, loaded_spec) = sqlite
        .load_checkpoint(&job_id.prefixed())
        .unwrap()
        .unwrap();
    assert_eq!(st, "completed");
    assert_eq!(seq, 5);
    assert_eq!(loaded_spec, spec_json);
}

/// 5. Native Rust `ScanProgram` using Turbo Intruder-style `ctx.queue` + `ctx.open_gate`.
#[tokio::test]
async fn native_scan_program_turbo_intruder_gate_works() {
    let addr = spawn_http_router(|path, _raw| (200, vec![], format!("ok:{path}"))).await;

    struct MiniRaceProgram {
        target: Target,
    }

    #[async_trait]
    impl ScanProgram for MiniRaceProgram {
        async fn run(&self, ctx: ScanContext) -> Result<(), EngineError> {
            let init = ctx
                .send(RequestPlan::new(self.target.clone(), WireRequest::get("/init")))
                .await?;
            assert_eq!(init.metrics.status_code, Some(200));

            for i in 0..5 {
                ctx.queue(
                    RequestPlan::new(self.target.clone(), WireRequest::get(format!("/g/{i}"))),
                    "g1",
                )
                .await?;
            }
            let batch = ctx
                .open_gate("g1", SyncStrategy::h1_last_byte_sync())
                .await?;
            assert_eq!(batch.exchanges.len(), 5);
            Ok(())
        }
    }

    let engine = HttpEngineBuilder::new().build().unwrap();
    let sink = Arc::new(MemorySink::new());
    let prog = Arc::new(MiniRaceProgram {
        target: Target::http("127.0.0.1", addr.port()),
    });

    let handle = engine
        .start_program(
            "mini-race",
            RatePolicy::default(),
            SafetyPolicy::disabled(),
            Vec::new(),
            prog,
            sink.clone(),
        )
        .await
        .unwrap();
    let summary = handle.wait().await.unwrap();
    assert_eq!(summary.final_state, JobState::Completed);
    // 1 init + 5 gated exchanges = 6 recorded exchanges in sink.
    assert_eq!(summary.completed, 6);
    assert_eq!(sink.records_snapshot().len(), 6);
}
