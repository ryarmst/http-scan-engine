//! `JobSnapshot::sent` is what the server received, whatever the reason for a request, and `max_requests` holds for it.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engine_client::{HttpEngine, HttpEngineBuilder, MemorySink, ProgramJobConfig, ScanContext, ScanProgram};
use engine_core::{
    ConnectOptions, Criterion, CriterionKind, EngineError, ExchangeRecord, ProtocolPreference, FlowSpec, FlowStep, JobSnapshot, JobState, RatePolicy, RedirectPolicy,
    RequestPlan, SafetyPolicy, ScanJobSpec, SessionSlotSpec, SessionVerifyCheck, SlotConnectionAffinity, StepAction, SyncStrategy,
    Target, TemplatedStepRequest, WireRequest, WorkloadSpec, SCAN_IR_VERSION,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Log = Arc<Mutex<Vec<String>>>;

/// Notes the path of each request. `/to/x` redirects to `/x`, `/once` closes a reused connection, and `/denied` is a 403.
async fn server() -> (Target, Log) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Log::default();
    let shared = log.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let log = shared.clone();
            tokio::spawn(async move {
                let (mut raw, mut buf, mut nth) = (Vec::new(), [0u8; 4096], 0);
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if !raw.ends_with(b"\r\n\r\n") {
                        continue;
                    }
                    // There are several if they were pipelined.
                    let heads = String::from_utf8_lossy(&raw).to_string();
                    raw.clear();
                    for path in heads.split_terminator("\r\n\r\n").map(|head| head.split(' ').nth(1).unwrap().to_string()) {
                        nth += 1;
                        log.lock().unwrap().push(path.clone());
                        if path == "/once" && nth > 1 {
                            return;
                        }
                        let head = match path.strip_prefix("/to") {
                            Some(to) => format!("302 Found\r\nLocation: {to}"),
                            None if path == "/denied" => "403 Forbidden".into(),
                            None => "200 OK".into(),
                        };
                        let _ = sock.write_all(format!("HTTP/1.1 {head}\r\nContent-Length: 0\r\n\r\n").as_bytes()).await;
                    }
                }
            });
        }
    });
    (Target::http("127.0.0.1", port), log)
}

fn get(target: &Target, path: &str) -> RequestPlan {
    RequestPlan::new(target.clone(), WireRequest::get(path.to_string()))
}

fn job(workload: WorkloadSpec, most: Option<u64>) -> ScanJobSpec {
    let mut spec = ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "limit".into(),
        metadata: BTreeMap::new(),
        session_slots: Vec::new(),
        payload_sets: BTreeMap::new(),
        workload,
        execution: Default::default(),
        rate: RatePolicy::default().with_max_concurrency(1),
        safety: SafetyPolicy::disabled(),
        triggers: Vec::new(),
        retention: Default::default(),
    };
    spec.execution.max_requests = most;
    spec
}

fn requests(items: Vec<RequestPlan>, most: Option<u64>) -> ScanJobSpec {
    job(WorkloadSpec::Requests { items }, most)
}

async fn run(spec: ScanJobSpec) -> (JobSnapshot, Vec<ExchangeRecord>) {
    let sink = Arc::new(MemorySink::new());
    let handle = HttpEngineBuilder::new().build().unwrap().start_job(spec, sink.clone()).await.unwrap();
    let snap = tokio::time::timeout(Duration::from_secs(10), handle.ended()).await.expect("the job did not end");
    (snap, sink.records_snapshot().iter().map(|r| (**r).clone()).collect())
}

fn count(log: &Log) -> u64 {
    log.lock().unwrap().len() as u64
}

fn assert_stopped(snap: &JobSnapshot, most: u64) {
    assert_eq!(snap.state, JobState::Aborted, "{snap:?}");
    let reason = snap.pause_reason.clone().unwrap();
    assert_eq!((reason.source.as_str(), reason.detail), ("limit:max_requests", format!("the job may send only {most} requests")));
}

/// Refusals look like the end of the session, and the check says that it still works.
fn with_session(mut spec: ScanJobSpec, target: &Target) -> ScanJobSpec {
    let status = |condition: &str| vec![Criterion { kind: CriterionKind::Simple, context: None, condition: condition.into() }];
    spec.session_slots = vec![SessionSlotSpec {
        slot_id: "alice".into(),
        state_id: None,
        placements: Vec::new(),
        vars: BTreeMap::new(),
        cookies: Vec::new(),
        cookie_jar: false,
        connection_affinity: SlotConnectionAffinity::Pooled,
        expires_after_secs: None,
        refresh_margin_secs: None,
        suspect_expired: status("$statusCode == 403"),
        verify_session: Some(SessionVerifyCheck { request: get(target, "/me"), valid_criteria: status("$statusCode == 200") }),
        max_auth_retries: 2,
    }];
    spec
}

fn as_alice(mut plan: RequestPlan) -> RequestPlan {
    plan.options.session_slot = Some("alice".into());
    plan
}

fn following(mut plan: RequestPlan) -> RequestPlan {
    plan.options.redirects = RedirectPolicy::Follow { max_hops: 5, preserve_auth_cross_origin: false };
    plan
}

#[tokio::test]
async fn many_requests_at_once_stop_at_exactly_the_limit() {
    let (target, log) = server().await;
    let items = (0..200).map(|i| get(&target, &format!("/{i}"))).collect();
    let mut spec = requests(items, Some(37));
    spec.rate = RatePolicy::default().with_max_concurrency(16);
    let (snap, records) = run(spec).await;
    assert_stopped(&snap, 37);
    assert_eq!((snap.sent, count(&log), records.len()), (37, 37, 37));
    assert_eq!((snap.completed, snap.failed, snap.blocked), (37, 0, 0));
}

#[tokio::test]
async fn a_job_that_needs_all_of_its_limit_completes() {
    let (target, log) = server().await;
    let (snap, _) = run(requests(vec![get(&target, "/a"), get(&target, "/b")], Some(2))).await;
    assert_eq!((snap.state, snap.pause_reason.is_none(), snap.sent, count(&log)), (JobState::Completed, true, 2, 2));
}

#[tokio::test]
async fn session_checks_count() {
    let (target, log) = server().await;
    let denied = |n: usize| (0..n).map(|_| as_alice(get(&target, "/denied"))).collect::<Vec<_>>();
    let (snap, records) = run(with_session(requests(denied(3), None), &target)).await;
    assert_eq!((snap.state, snap.completed, snap.sent, count(&log), records.len()), (JobState::Completed, 3, 6, 6, 3));

    // The check of the third one isn't sent. Without it, its answer can't be told from that of an ended session.
    log.lock().unwrap().clear();
    let (snap, records) = run(with_session(requests(denied(5), Some(5)), &target)).await;
    assert_stopped(&snap, 5);
    assert_eq!((snap.completed, snap.sent, count(&log), records.len()), (2, 5, 5, 2));
    assert!(snap.paused_slots.is_empty());
}

#[tokio::test]
async fn a_session_check_that_the_limit_cuts_short_is_no_expired_session() {
    let (target, log) = server().await;
    let mut spec = with_session(requests(vec![as_alice(get(&target, "/denied"))], Some(2)), &target);
    spec.session_slots[0].verify_session.as_mut().unwrap().request = following(get(&target, "/to/me"));
    let (snap, records) = run(spec).await;
    assert_stopped(&snap, 2);
    assert_eq!((snap.sent, count(&log), records.len()), (2, 2, 0));
    assert!(snap.paused_slots.is_empty());
}

#[tokio::test]
async fn redirects_count_and_the_answer_before_a_refused_one_stays() {
    let (target, log) = server().await;
    let (snap, _) = run(requests(vec![following(get(&target, "/to/to/end"))], None)).await;
    assert_eq!((snap.completed, snap.sent, count(&log)), (1, 3, 3));

    log.lock().unwrap().clear();
    let (snap, records) = run(requests(vec![following(get(&target, "/to/to/end")), get(&target, "/next")], Some(2))).await;
    assert_stopped(&snap, 2);
    assert_eq!((snap.sent, log.lock().unwrap().clone()), (2, vec!["/to/to/end".to_string(), "/to/end".to_string()]));
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].metrics.status_code, Some(302));
    assert_eq!(records[0].metrics.redirect_refused.as_deref(), Some("the job may send only 2 requests"));
}

#[tokio::test]
async fn a_request_that_is_sent_again_counts_twice() {
    let (target, log) = server().await;
    let items = || vec![get(&target, "/first"), get(&target, "/once")];
    let (snap, records) = run(requests(items(), None)).await;
    assert_eq!((snap.completed, snap.sent, count(&log)), (2, 3, 3));
    assert!(records[1].resent);

    log.lock().unwrap().clear();
    let (snap, records) = run(requests(items(), Some(2))).await;
    assert_stopped(&snap, 2);
    assert_eq!((snap.sent, count(&log), records.len()), (2, 2, 1));
}

#[tokio::test]
async fn a_gate_that_belongs_together_is_sent_as_a_whole_or_not_at_all() {
    let last_byte = SyncStrategy::Http1LastByteSync {
        tail_bytes: 1,
        warmup_connections: false,
        inter_stage_delay: Duration::ZERO,
        disable_nagle_on_flush: true,
    };
    let paced = SyncStrategy::Paced { interval: Duration::ZERO, jitter: Duration::ZERO, interleave: false };
    for (strategy, most) in [(last_byte, 4), (SyncStrategy::Concurrent { max_in_flight: 4 }, 6), (paced, 6)] {
        let (target, log) = server().await;
        let gate = |id: &str| FlowStep {
            id: id.into(),
            session_slot: None,
            action: StepAction::Gate {
                strategy: strategy.clone(),
                items: (0..4).map(|_| TemplatedStepRequest { plan: get(&target, "/race"), bindings: Vec::new() }).collect(),
            },
            extract: Vec::new(),
            transitions: Vec::new(),
        };
        let flow = || WorkloadSpec::Flow(FlowSpec { steps: vec![gate("one"), gate("two")], ..serde_json::from_str(r#"{"steps":[]}"#).unwrap() });
        let (snap, _) = run(job(flow(), None)).await;
        assert_eq!((snap.completed, snap.sent, count(&log)), (8, 8, 8), "{strategy:?}");

        log.lock().unwrap().clear();
        let (snap, records) = run(job(flow(), Some(6))).await;
        assert_stopped(&snap, 6);
        assert_eq!((snap.sent, count(&log), records.len()), (most, most, most as usize), "{strategy:?}");
    }
}

#[tokio::test]
async fn a_blocked_gate_has_sent_nothing() {
    let (target, log) = server().await;
    let strategy = SyncStrategy::Http1LastByteSync {
        tail_bytes: 1,
        warmup_connections: false,
        inter_stage_delay: Duration::ZERO,
        disable_nagle_on_flush: true,
    };
    let spec = |path| serde_json::from_value(serde_json::json!({
        "steps": [{ "id": "gate", "action": serde_json::to_value(StepAction::Gate {
            strategy: strategy.clone(),
            items: ["/ok", path].map(|p| TemplatedStepRequest { plan: get(&target, p), bindings: Vec::new() }).into(),
        }).unwrap() }]
    })).unwrap();
    let mut blocked = job(WorkloadSpec::Flow(spec("/secret")), None);
    blocked.safety.scope_excludes = vec!["/secret".into()];
    let (snap, _) = run(blocked).await;
    assert_eq!((snap.sent, snap.completed, count(&log)), (0, 0, 0), "{snap:?}");
}

/// Sends on a connection of its own, and goes on after an error.
struct Stubborn(Target);

#[async_trait::async_trait]
impl ScanProgram for Stubborn {
    async fn run(&self, ctx: ScanContext) -> Result<(), EngineError> {
        let mut conn = ctx.connect(&self.0, ConnectOptions::default()).await?;
        for _ in 0..3 {
            let _ = conn.send(WireRequest::get("/own"), Default::default()).await;
        }
        let _ = conn.send_pipelined(vec![WireRequest::get("/a"), WireRequest::get("/b")], Default::default()).await;
        Ok(())
    }
}

#[tokio::test]
async fn the_connections_of_a_program_count_and_it_cannot_ignore_the_limit() {
    for (most, sent, state) in [(None, 5, JobState::Completed), (Some(5), 5, JobState::Completed), (Some(4), 3, JobState::Aborted)] {
        let (target, log) = server().await;
        let mut config = ProgramJobConfig::new("stubborn").with_safety(SafetyPolicy::disabled());
        config.execution.max_requests = most;
        let engine = HttpEngineBuilder::new().build().unwrap();
        let handle = engine.start_program(config, Arc::new(Stubborn(target)), Arc::new(MemorySink::new())).await.unwrap();
        let snap = tokio::time::timeout(Duration::from_secs(10), handle.ended()).await.unwrap();
        assert_eq!((snap.state, snap.sent, count(&log)), (state, sent, sent), "{most:?}");
    }
}

/// Prepares what the engine refuses by itself, and then sends a good request.
struct Refused(Target);

#[async_trait::async_trait]
impl ScanProgram for Refused {
    async fn run(&self, ctx: ScanContext) -> Result<(), EngineError> {
        let mut http3 = get(&self.0, "/h3");
        http3.target.protocol = ProtocolPreference::Http3Only;
        let last_byte = SyncStrategy::Http1LastByteSync {
            tail_bytes: 1,
            warmup_connections: false,
            inter_stage_delay: Duration::ZERO,
            disable_nagle_on_flush: true,
        };
        for strategy in [SyncStrategy::Http3Burst, last_byte] {
            let mut gate = ctx.batch(strategy);
            gate.queue(http3.clone());
            assert_eq!(gate.prepare().await.err().unwrap().kind(), "unsupported_protocol");
        }
        assert_eq!(ctx.send(http3).await.err().unwrap().kind(), "unsupported_protocol");
        ctx.send(get(&self.0, "/good")).await.map(|_| ())
    }
}

#[tokio::test]
async fn what_the_engine_refuses_by_itself_uses_up_nothing() {
    let (target, log) = server().await;
    let mut config = ProgramJobConfig::new("refused").with_safety(SafetyPolicy::disabled());
    config.execution.max_requests = Some(1);
    let engine = HttpEngineBuilder::new().build().unwrap();
    let handle = engine.start_program(config, Arc::new(Refused(target)), Arc::new(MemorySink::new())).await.unwrap();
    let snap = tokio::time::timeout(Duration::from_secs(10), handle.ended()).await.unwrap();
    assert_eq!((snap.state, snap.sent), (JobState::Completed, 1), "{snap:?}");
    assert_eq!(*log.lock().unwrap(), ["/good"]);
}
