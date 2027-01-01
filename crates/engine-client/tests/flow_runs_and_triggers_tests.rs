//! A payload that fails ends only its own run of a flow, and triggers and safety controls work in every workload.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engine_client::{HttpEngine, HttpEngineBuilder, MemorySink};
use engine_core::{
    Criterion, EngineError, FlowSpec, FlowStep, InsertionPoint, JobSnapshot, JobState, LocatorStep,
    PayloadIterationSpec, PayloadSource, RatePolicy, RequestPlan, RunFailure, SafetyPolicy, ScanJobSpec, StepAction, StepBinding,
    SyncStrategy, Target, TemplatedStepRequest, TriggerAction, TriggerRule, WireRequest, WorkloadSpec,
    SCAN_IR_VERSION,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Answers with 200, but closes the connection for `/0`, and says 429 for `/busy`. Remembers the paths.
async fn spawn_target() -> (Target, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let paths = Arc::new(Mutex::new(Vec::new()));
    let seen = paths.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                while let Ok(n @ 1..) = sock.read(&mut buf).await {
                    raw.extend_from_slice(&buf[..n]);
                    if !raw.ends_with(b"\r\n\r\n") {
                        continue;
                    }
                    let path = String::from_utf8_lossy(&raw).split(' ').nth(1).unwrap().to_string();
                    raw.clear();
                    seen.lock().unwrap().push(path.clone());
                    let answer: &[u8] = match path.as_str() {
                        "/0" => return,
                        "/busy" => b"HTTP/1.1 429 Slow\r\nRetry-After: 1\r\nContent-Length: 0\r\n\r\n",
                        _ => b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                    };
                    let _ = sock.write_all(answer).await;
                }
            });
        }
    });
    (Target::http("127.0.0.1", port), paths)
}

fn get(target: &Target, path: &str) -> RequestPlan {
    RequestPlan::new(target.clone(), WireRequest::get(path.to_string()))
}

fn job(workload: WorkloadSpec, payloads: &[&str]) -> ScanJobSpec {
    let items = payloads.iter().map(|p| p.to_string()).collect();
    ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "runs".into(),
        metadata: BTreeMap::new(),
        session_slots: Vec::new(),
        payload_sets: BTreeMap::from([("ids".to_string(), PayloadSource::Inline { items, sha256: None })]),
        workload,
        execution: Default::default(),
        rate: RatePolicy::default().with_max_concurrency(2),
        safety: SafetyPolicy::disabled(),
        triggers: Vec::new(),
        retention: Default::default(),
    }
}

fn send(id: &str, plan: RequestPlan, pin: Option<&str>) -> FlowStep {
    step(id, StepAction::Send { plan, bindings: Vec::new(), pin_connection_alias: pin.map(String::from) })
}
fn step(id: &str, action: StepAction) -> FlowStep {
    FlowStep { id: id.into(), session_slot: None, action, extract: Vec::new(), transitions: Vec::new() }
}
fn flow(steps: Vec<FlowStep>, teardown: Vec<FlowStep>, repeat: bool) -> WorkloadSpec {
    WorkloadSpec::Flow(FlowSpec {
        initial_vars: BTreeMap::new(),
        cookie_jar: Default::default(),
        iterate_payloads: repeat.then(|| PayloadIterationSpec { payload_set_ref: "ids".into(), var_name: "id".into() }),
        baseline: None,
        max_steps_per_run: 8,
        steps,
        teardown,
    })
}
/// Sends `/<payload>`.
fn by_payload(target: &Target, id: &str) -> FlowStep {
    let whole = LocatorStep::RegexGroup { scope: engine_core::LocatorScope::Target, pattern: "^/(x)$".into(), group: 1 };
    let bindings = vec![StepBinding { target: InsertionPoint::simple("id", whole), value_expr: "{$payload.id}".into() }];
    step(id, StepAction::Send { plan: get(target, "/x"), bindings, pin_connection_alias: None })
}

async fn run(spec: ScanJobSpec) -> (JobSnapshot, Arc<MemorySink>) {
    let sink = Arc::new(MemorySink::new());
    let handle = HttpEngineBuilder::new().build().unwrap().start_job(spec, sink.clone()).await.unwrap();
    (tokio::time::timeout(Duration::from_secs(20), handle.ended()).await.unwrap(), sink)
}

#[tokio::test]
async fn a_payload_without_an_answer_ends_only_its_own_run() {
    let (target, paths) = spawn_target().await;
    let all = ["1", "2", "0", "3", "4", "5"];
    let (snap, sink) = run(job(flow(vec![by_payload(&target, "1"), send("2", get(&target, "/next"), None)], vec![send("t", get(&target, "/done"), None)], true), &all)).await;
    assert_eq!((snap.state, snap.completed, snap.failed, snap.failed_runs), (JobState::Completed, 16, 1, 1), "{snap:?}");
    let [RunFailure { run_id, payload_index: Some(2), error: Some(_), teardown_error: None }] = &snap.run_failures[..] else { panic!("{:?}", snap.run_failures) };
    assert_eq!(sink.records_snapshot().iter().filter(|r| r.attribution.run_id.as_ref() == Some(run_id) && r.error.is_some()).count(), 1);
    let sent = paths.lock().unwrap().clone();
    for p in all {
        assert!(sent.contains(&format!("/{p}")), "{p} was sent: {sent:?}");
    }
    assert_eq!(sent.iter().filter(|p| *p == "/done").count(), 6, "each run is cleaned up");
}

#[tokio::test]
async fn a_job_in_which_every_run_fails_has_failed() {
    let (target, _) = spawn_target().await;
    let (snap, _) = run(job(flow(vec![by_payload(&target, "1")], Vec::new(), true), &["0", "0"])).await;
    assert_eq!((snap.state, snap.failed_runs), (JobState::Failed, 2));
    assert!(snap.error.unwrap().contains("all 2 runs failed"));
}

#[tokio::test]
async fn a_failed_teardown_is_kept_beside_the_reason_of_the_run() {
    let (target, _) = spawn_target().await;
    let teardown = vec![send("t", get(&target, "/0"), None)];
    let (snap, _) = run(job(flow(vec![by_payload(&target, "1")], teardown, true), &["1", "0"])).await;
    assert_eq!((snap.state, snap.failed_runs), (JobState::Completed, 1));
    let reasons: Vec<_> = snap.run_failures.iter().map(|f| (f.payload_index, f.error.is_some(), f.teardown_error.is_some())).collect();
    assert_eq!(reasons, [(Some(0), false, true), (Some(1), true, true)]);
}

#[tokio::test]
async fn the_limits_still_stop_a_flow_whose_payloads_fail() {
    let (target, paths) = spawn_target().await;
    for pin in [None, Some("c")] {
        paths.lock().unwrap().clear();
        let mut spec = job(flow(vec![send("1", get(&target, "/0"), pin)], Vec::new(), true), &["a"; 30]);
        spec.safety = SafetyPolicy { max_consecutive_errors: Some(3), ..SafetyPolicy::safe_default() };
        let handle = HttpEngineBuilder::new().build().unwrap().start_job(spec, Arc::new(MemorySink::new())).await.unwrap();
        for _ in 0..200 {
            if handle.status().await.state == JobState::Paused { break; }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let snap = handle.status().await;
        assert_eq!((snap.state, snap.failed), (JobState::Paused, 3), "{pin:?}");
        handle.cancel().await.unwrap();
        let snap = handle.ended().await;
        assert_eq!((snap.state, snap.failed_runs), (JobState::Cancelled, 3), "a cancelled run isn't a failed one");
    }
}

#[tokio::test]
async fn a_flow_without_its_payload_set_is_refused() {
    let (target, _) = spawn_target().await;
    let mut spec = job(flow(vec![by_payload(&target, "1")], Vec::new(), true), &[]);
    spec.payload_sets.clear();
    let started = HttpEngineBuilder::new().build().unwrap().start_job(spec, Arc::new(MemorySink::new())).await;
    assert!(matches!(started.err(), Some(EngineError::InvalidTarget(m)) if m.contains("'ids' not found")));
}

fn gate() -> SyncStrategy {
    SyncStrategy::Http1LastByteSync { tail_bytes: 1, warmup_connections: false, inter_stage_delay: Duration::ZERO, disable_nagle_on_flush: true }
}
fn batch(target: &Target, path: &str, n: usize) -> WorkloadSpec {
    WorkloadSpec::Batched { strategy: gate(), rounds: 1, round_delay: Duration::ZERO, setup: Vec::new(), items: vec![get(target, path); n], teardown: Vec::new() }
}

#[tokio::test]
async fn triggers_work_in_every_workload() {
    let (target, _) = spawn_target().await;
    let items = ["/a", "/b"].map(|p| TemplatedStepRequest { plan: get(&target, p), bindings: Vec::new() }).to_vec();
    let workloads = [
        ("requests", WorkloadSpec::Requests { items: vec![get(&target, "/a"), get(&target, "/b")] }),
        ("batched", batch(&target, "/a", 2)),
        ("flow", flow(vec![send("1", get(&target, "/a"), None), send("2", get(&target, "/b"), None)], Vec::new(), false)),
        ("pinned flow", flow(vec![send("1", get(&target, "/a"), Some("c")), send("2", get(&target, "/b"), Some("c"))], Vec::new(), false)),
        ("gate in a flow", flow(vec![step("1", StepAction::Gate { strategy: gate(), items })], Vec::new(), false)),
    ];
    for (name, workload) in workloads {
        let mut spec = job(workload, &[]);
        let ok = serde_json::from_value::<Criterion>(serde_json::json!({ "condition": "$statusCode == 200" })).unwrap();
        spec.triggers = vec![TriggerRule { id: "ok".into(), criteria: vec![ok], action: TriggerAction::TagOnly }];
        let (snap, sink) = run(spec).await;
        assert_eq!((snap.state, snap.completed, snap.trigger_hits), (JobState::Completed, 2, 2), "{name}");
        assert!(sink.records_snapshot().iter().all(|r| r.trigger_hits.len() == 1 && r.response.is_some()), "{name}: the hits are stored");
    }
}

#[tokio::test]
async fn a_busy_server_makes_a_batch_wait_once() {
    let (target, _) = spawn_target().await;
    let mut spec = job(batch(&target, "/busy", 4), &[]);
    spec.safety = SafetyPolicy { max_429_in_window: None, ..SafetyPolicy::safe_default() };
    let started = Instant::now();
    let (snap, _) = run(spec).await;
    assert_eq!((snap.state, snap.completed), (JobState::Completed, 4));
    assert!((Duration::from_millis(900)..Duration::from_secs(3)).contains(&started.elapsed()), "{:?}", started.elapsed());
}

#[tokio::test]
async fn a_request_that_waits_for_its_turn_is_not_sent_after_a_cancel() {
    let (target, paths) = spawn_target().await;
    let items = (1..=20).map(|i| get(&target, &format!("/{i}"))).collect();
    let mut spec = job(WorkloadSpec::Requests { items }, &[]);
    spec.rate = RatePolicy { requests_per_second: Some(5.0), ..RatePolicy::default().with_max_concurrency(8) };
    let handle = HttpEngineBuilder::new().build().unwrap().start_job(spec, Arc::new(MemorySink::new())).await.unwrap();
    while handle.status().await.completed < 2 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    handle.cancel().await.unwrap();
    let sent = paths.lock().unwrap().len();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(paths.lock().unwrap().len(), sent);
    assert_eq!(handle.ended().await.state, JobState::Cancelled);
}
