//! Every request a job attempts leaves a record, and every job that fails says so.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use engine_client::{
    ExchangeQueryFilter, HttpEngine, HttpEngineBuilder, JobHandle, ProgramJobConfig, ScanContext,
    ScanProgram, SqliteSink,
};
use engine_core::{
    Attribution, CombinatorMode, EngineError, ExecutionPolicy, FlowSpec, FlowStep, InsertionPoint,
    JobSnapshot, JobState, LocatorStep, PauseReason, PayloadSource, RatePolicy, RequestPlan, SafetyClass,
    SafetyPolicy, ScanJobSpec, StepAction, SyncStrategy, Target, TemplateTarget,
    TemplatedStepRequest, WireRequest, WorkloadSpec, SCAN_IR_VERSION,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Answers every request with `200`, except that it closes the connection if the path has "crash",
/// and doesn't answer if it has "hang".
async fn spawn_target() -> Target {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if !raw.ends_with(b"\r\n\r\n") {
                        continue;
                    }
                    let path = String::from_utf8_lossy(&raw).split(' ').nth(1).unwrap().to_string();
                    raw.clear();
                    if path.contains("crash") {
                        return;
                    }
                    if path.contains("hang") {
                        continue;
                    }
                    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
                }
            });
        }
    });
    Target::http("127.0.0.1", port)
}

fn get(target: &Target, path: &str) -> RequestPlan {
    let mut plan = RequestPlan::new(target.clone(), WireRequest::get(path.to_string()));
    plan.attribution = Attribution {
        interaction_id: Some(path.into()),
        ..Default::default()
    };
    plan
}

fn job(workload: WorkloadSpec) -> ScanJobSpec {
    ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "accounting".into(),
        metadata: BTreeMap::new(),
        session_slots: Vec::new(),
        payload_sets: BTreeMap::from([(
            "words".to_string(),
            PayloadSource::Inline {
                items: vec!["a".into(), "crash".into(), "b".into()],
                sha256: None,
            },
        )]),
        workload,
        execution: Default::default(),
        rate: RatePolicy::default().with_max_concurrency(2),
        safety: SafetyPolicy::disabled(),
        triggers: Vec::new(),
        retention: Default::default(),
    }
}

async fn ended(handle: &JobHandle) -> JobSnapshot {
    for _ in 0..250 {
        let snap = handle.status().await;
        if !matches!(snap.state, JobState::Pending | JobState::Running) {
            return snap;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the job did not end: {:?}", handle.status().await);
}

/// Runs a job and gives its snapshot, with (interaction, status, error kind) of each stored record.
async fn run(spec: ScanJobSpec) -> (JobSnapshot, Vec<(String, Option<u16>, Option<String>)>) {
    let engine = HttpEngineBuilder::new().build().unwrap();
    let sqlite = Arc::new(SqliteSink::open_in_memory().unwrap());
    let handle = engine.start_job(spec, sqlite.clone()).await.unwrap();
    let snap = ended(&handle).await;
    let rows = sqlite
        .query_summaries(&ExchangeQueryFilter {
            job_id: Some(snap.job_id.prefixed()),
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .map(|r| (r.interaction_id.unwrap_or_default(), r.status_code, r.error_kind))
        .collect::<Vec<_>>();
    assert_eq!(
        rows.len() as u64,
        snap.completed + snap.failed + snap.blocked,
        "each request is stored and counted once"
    );
    (snap, rows)
}

fn template(target: &Target, id: &str, step: LocatorStep) -> TemplateTarget {
    let mut base = get(target, "/item?id=1");
    base.attribution.interaction_id = Some(id.into());
    TemplateTarget {
        base,
        insertion_points: vec![InsertionPoint::simple("id", step)],
        payload_set_refs: vec!["words".into()],
        attack_mode: CombinatorMode::Sniper,
    }
}

fn last_byte_sync() -> SyncStrategy {
    SyncStrategy::Http1LastByteSync {
        tail_bytes: 1,
        warmup_connections: false,
        inter_stage_delay: Duration::ZERO,
        disable_nagle_on_flush: true,
    }
}

fn query_param() -> LocatorStep {
    LocatorStep::QueryParam {
        name: "id".into(),
        occurrence: None,
    }
}

fn json_pointer() -> LocatorStep {
    LocatorStep::JsonPointer {
        pointer: "/id".into(),
    }
}

#[tokio::test]
async fn requests_that_fail_or_are_blocked_are_stored() {
    let target = spawn_target().await;
    let mut destructive = get(&target, "/delete");
    destructive.options.safety_class = SafetyClass::Destructive;
    let mut spec = job(WorkloadSpec::Requests {
        items: vec![get(&target, "/ok"), get(&target, "/crash"), get(&target, "/admin"), destructive],
    });
    spec.safety.scope_excludes = vec!["/admin".into()];
    spec.safety.max_safety_class = SafetyClass::StateChanging;

    let (snap, mut rows) = run(spec).await;
    assert_eq!(snap.state, JobState::Completed);
    assert_eq!((snap.completed, snap.failed, snap.blocked, snap.total), (1, 1, 2, Some(4)));
    rows.sort();
    assert_eq!(rows[0], ("/admin".into(), None, Some("scope_blocked".into())));
    assert_eq!(rows[1].0, "/crash");
    assert_eq!(rows[1].1, None);
    assert!(rows[1].2.is_some());
    assert_eq!(rows[2], ("/delete".into(), None, Some("safety_class_exceeded".into())));
    assert_eq!(rows[3], ("/ok".into(), Some(200), None));
}

#[tokio::test]
async fn the_payload_of_a_failed_request_is_stored() {
    let target = spawn_target().await;
    let engine = HttpEngineBuilder::new().build().unwrap();
    let sqlite = Arc::new(SqliteSink::open_in_memory().unwrap());
    let t = template(&target, "int_1", query_param());
    let handle = engine
        .start_job(job(WorkloadSpec::MultiTemplated { targets: vec![t], baseline: None }), sqlite.clone())
        .await
        .unwrap();
    ended(&handle).await;

    let failed = |has_error| {
        sqlite
            .query_summaries(&ExchangeQueryFilter { has_error: Some(has_error), ..Default::default() })
            .unwrap()
    };
    assert_eq!(failed(false).len(), 2);
    let rows = failed(true);
    assert_eq!(rows.len(), 1);
    let rec = sqlite.get_exchange(&rows[0].exchange_id).unwrap().unwrap();
    assert_eq!(&rec.applied_payloads[0].payload[..], b"crash");
    assert_eq!(rec.attribution.payload_index, Some(1));
    let by_kind = ExchangeQueryFilter { error_kind: rows[0].error_kind.clone(), ..Default::default() };
    assert_eq!(sqlite.query_summaries(&by_kind).unwrap().len(), 1);
}

#[tokio::test]
async fn batched_requests_are_each_stored() {
    let target = spawn_target().await;
    for strategy in [
        SyncStrategy::Concurrent { max_in_flight: 3 },
        SyncStrategy::Paced { interval: Duration::ZERO, jitter: Duration::ZERO, interleave: false },
        last_byte_sync(),
    ] {
        let (snap, _) = run(job(WorkloadSpec::Batched {
            strategy,
            rounds: 2,
            round_delay: Duration::ZERO,
            setup: Vec::new(),
            items: vec![get(&target, "/a"), get(&target, "/crash"), get(&target, "/b")],
            teardown: Vec::new(),
        }))
        .await;
        assert_eq!((snap.state, snap.completed, snap.failed), (JobState::Completed, 4, 2));
    }
}

#[tokio::test]
async fn a_batch_without_a_reachable_target_fails_and_stores_its_requests() {
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let target = Target::http("127.0.0.1", closed.port());
    let (snap, rows) = run(job(WorkloadSpec::Batched {
        strategy: last_byte_sync(),
        rounds: 1,
        round_delay: Duration::ZERO,
        setup: Vec::new(),
        items: vec![get(&target, "/a"), get(&target, "/b")],
        teardown: Vec::new(),
    }))
    .await;
    assert_eq!((snap.state, snap.failed, rows.len()), (JobState::Failed, 2, 2));
    assert!(snap.error.is_some());
}

#[tokio::test]
async fn flow_steps_are_each_stored_and_a_failed_step_fails_the_job() {
    let target = spawn_target().await;
    let step = |id: &str, action| FlowStep {
        id: id.into(),
        session_slot: None,
        action,
        extract: Vec::new(),
        transitions: Vec::new(),
    };
    let send = |path: &str, pin: Option<&str>| StepAction::Send {
        plan: get(&target, path),
        bindings: Vec::new(),
        pin_connection_alias: pin.map(String::from),
    };
    let gate = StepAction::Gate {
        strategy: SyncStrategy::Concurrent { max_in_flight: 2 },
        items: ["/a", "/crash"]
            .map(|p| TemplatedStepRequest { plan: get(&target, p), bindings: Vec::new() })
            .to_vec(),
    };
    let flow = |steps| {
        job(WorkloadSpec::Flow(FlowSpec {
            initial_vars: BTreeMap::new(),
            cookie_jar: Default::default(),
            iterate_payloads: None,
            baseline: None,
            max_steps_per_run: 8,
            steps,
            teardown: Vec::new(),
        }))
    };

    for pin in [None, Some("c")] {
        let (snap, _) = run(flow(vec![step("1", send("/ok", pin)), step("2", send("/crash", pin)), step("3", send("/never", pin))])).await;
        assert_eq!((snap.state, snap.completed, snap.failed), (JobState::Failed, 1, 1), "{pin:?}");
        assert!(snap.error.is_some());
    }
    let (snap, _) = run(flow(vec![step("1", gate)])).await;
    assert_eq!((snap.state, snap.completed, snap.failed), (JobState::Completed, 1, 1));

    let mut blocked = flow(vec![step("1", send("/admin", None))]);
    blocked.safety.scope_excludes = vec!["/admin".into()];
    let (snap, _) = run(blocked).await;
    assert_eq!((snap.state, snap.blocked), (JobState::Failed, 1));
}

#[tokio::test]
async fn templates_that_cannot_be_filled_are_refused_or_skipped_by_name() {
    let target = spawn_target().await;
    let engine = HttpEngineBuilder::new().build().unwrap();
    let sink = Arc::new(SqliteSink::open_in_memory().unwrap());
    let bad = template(&target, "int_bad", json_pointer());

    let single = job(WorkloadSpec::Templated {
        base: bad.base.clone(),
        insertion_points: bad.insertion_points.clone(),
        payload_set_refs: bad.payload_set_refs.clone(),
        attack_mode: bad.attack_mode,
        baseline: None,
    });
    assert!(engine.start_job(single, sink.clone()).await.is_err());

    let mut mixed = job(WorkloadSpec::MultiTemplated {
        targets: vec![template(&target, "int_good", query_param()), bad.clone(), bad],
        baseline: None,
    });
    let refused = engine.start_job(mixed.clone(), sink.clone()).await.err().unwrap().to_string();
    assert!(refused.contains("target 1 (int_bad)") && refused.contains("target 2 (int_bad)"), "{refused}");
    assert!(!refused.contains("int_good"));

    // Without any valid target there is nothing to run, so skipping doesn't help.
    let mut none = mixed.clone();
    none.execution.skip_invalid_targets = true;
    let WorkloadSpec::MultiTemplated { targets, .. } = &mut none.workload else { unreachable!() };
    targets.remove(0);
    let refused = engine.start_job(none, sink.clone()).await.err().unwrap().to_string();
    assert!(refused.contains("2 of 2 targets"), "{refused}");

    mixed.execution = ExecutionPolicy { skip_invalid_targets: true, ..Default::default() };
    let (snap, rows) = run(mixed).await;
    assert_eq!((snap.state, rows.len()), (JobState::Completed, 3));
    assert_eq!(snap.skipped_targets.iter().map(|t| t.index).collect::<Vec<_>>(), [1, 2]);
}

#[tokio::test]
async fn failed_requests_show_how_long_they_took() {
    let target = spawn_target().await;
    let mut hang = get(&target, "/hang");
    hang.options.timeouts.read = Duration::from_millis(300);
    let items = vec![hang, get(&target, "/crash"), get(&target, "/admin")];
    let batch = |strategy, items: &[RequestPlan]| WorkloadSpec::Batched {
        strategy,
        rounds: 1,
        round_delay: Duration::ZERO,
        setup: Vec::new(),
        items: items.to_vec(),
        teardown: Vec::new(),
    };
    for workload in [
        WorkloadSpec::Requests { items: items.clone() },
        batch(SyncStrategy::Concurrent { max_in_flight: 3 }, &items[..2]),
        batch(SyncStrategy::h1_last_byte_sync(), &items[..2]),
    ] {
        let mut spec = job(workload);
        spec.safety.scope_excludes = vec!["/admin".into()];
        let engine = HttpEngineBuilder::new().build().unwrap();
        let sqlite = Arc::new(SqliteSink::open_in_memory().unwrap());
        ended(&engine.start_job(spec, sqlite.clone()).await.unwrap()).await;
        for r in sqlite.query_summaries(&ExchangeQueryFilter::default()).unwrap() {
            let (id, us) = (r.interaction_id.unwrap(), r.total_us);
            let expected = match id.as_str() {
                "/hang" => us >= 300_000,
                "/crash" => us > 0 && us < 300_000,
                _ => us == 0,
            };
            assert!(expected, "{id} took {us} µs");
        }
    }
}

struct Broken {
    panics: bool,
}

#[async_trait]
impl ScanProgram for Broken {
    async fn run(&self, _ctx: ScanContext) -> Result<(), EngineError> {
        assert!(!self.panics, "boom");
        Err(EngineError::Parse("boom".into()))
    }
}

#[tokio::test]
async fn programs_that_fail_or_panic_end_as_failed() {
    let engine = HttpEngineBuilder::new().build().unwrap();
    for panics in [false, true] {
        let sink = Arc::new(SqliteSink::open_in_memory().unwrap());
        let handle = engine
            .start_program(ProgramJobConfig::new("broken"), Arc::new(Broken { panics }), sink)
            .await
            .unwrap();
        let snap = ended(&handle).await;
        assert_eq!(snap.state, JobState::Failed);
        assert!(snap.error.is_some());
        assert!(handle.wait().await.is_err());
    }
}

#[tokio::test]
async fn results_name_their_payload_and_test_and_can_be_filtered_by_them() {
    let target = spawn_target().await;
    let point = InsertionPoint::simple("q", LocatorStep::QueryParam { name: "q".into(), occurrence: None });
    let mut base = get(&target, "/ok?q=1");
    base.attribution.test_case_id = Some("test-a".into());
    let mut spec = job(WorkloadSpec::Templated {
        base,
        insertion_points: vec![point],
        payload_set_refs: vec!["words".into()],
        attack_mode: CombinatorMode::Sniper,
        baseline: None,
    });
    let items = vec!["x".into(), "crash".into(), "z".into()];
    spec.payload_sets.insert("words".into(), PayloadSource::Inline { sha256: None, items });
    let engine = HttpEngineBuilder::new().build().unwrap();
    let sqlite = Arc::new(SqliteSink::open_in_memory().unwrap());
    ended(&engine.start_job(spec, sqlite.clone()).await.unwrap()).await;

    let find = |filter| sqlite.query_summaries(&filter).unwrap();
    let mut rows = find(ExchangeQueryFilter { test_case_id: Some("test-a".into()), ..Default::default() });
    rows.sort_by_key(|r| r.payload_index);
    let got: Vec<_> = rows
        .iter()
        .map(|r| (r.payload_index, r.payload_set_id.as_deref(), r.error_kind.is_some()))
        .collect();
    let words = Some("words");
    assert_eq!(got, [(Some(0), words, false), (Some(1), words, true), (Some(2), words, false)]);
    assert_eq!(rows[0].header_names_hash, rows[2].header_names_hash);

    let named = |name: &str| ExchangeQueryFilter { parameter_name: Some(name.into()), ..Default::default() };
    assert_eq!((find(named("q")).len(), find(named("other")).len()), (3, 0));
    let filter = ExchangeQueryFilter { structure_hash: Some("0x0".into()), ..Default::default() };
    assert_eq!(find(filter).len(), 0);
}

#[tokio::test]
async fn a_job_that_has_ended_cannot_be_paused_resumed_or_cancelled() {
    let target = spawn_target().await;
    let engine = HttpEngineBuilder::new().build().unwrap();
    let sink = Arc::new(SqliteSink::open_in_memory().unwrap());
    let spec = job(WorkloadSpec::Requests { items: vec![get(&target, "/a")] });
    let handle = engine.start_job(spec, sink).await.unwrap();
    assert_eq!(ended(&handle).await.state, JobState::Completed);

    let health = |s: JobSnapshot| serde_json::to_value(s.health).unwrap();
    let before = health(handle.status().await);
    let mut events = handle.subscribe();
    handle.pause(PauseReason::operator("too late")).await.unwrap();
    assert_eq!(handle.status().await.state, JobState::Completed);
    handle.resume().await.unwrap();
    assert_eq!(handle.status().await.state, JobState::Completed);
    handle.cancel().await.unwrap();
    assert_eq!(handle.status().await.state, JobState::Completed);
    assert_eq!(health(handle.status().await), before);
    assert!(events.try_recv().is_err(), "nothing has changed, so there is no event");
    assert_eq!(handle.wait().await.unwrap().final_state, JobState::Completed);
}
