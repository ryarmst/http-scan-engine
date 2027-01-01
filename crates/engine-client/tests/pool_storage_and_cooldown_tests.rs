//! Connections are kept apart by client identity and closed when idle, lost results fail the job, a server's
//! `Retry-After` holds the whole job, and the teardown of a batch runs after a failure.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use engine_client::pool::PoolKey;
use engine_client::rate::JobRateLimiter;
use engine_client::{ExchangeSink, FanoutSink, HttpEngine, HttpEngineBuilder, JobHandle, MemorySink, SqliteSink};
use engine_core::{
    ClientCertConfig, EngineError, ExchangeRecord, FlowStep, JobId, JobSnapshot, JobState, ProtocolPreference, RatePolicy, RequestPlan, SafetyPolicy,
    ScanJobSpec, StepAction, SyncStrategy, Target, TlsProfile, WireRequest, WorkloadSpec, SCAN_IR_VERSION,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// What a server saw: the path of each request with its time, and the time at which a connection was closed.
#[derive(Default)]
struct Seen {
    requests: Vec<(String, Instant)>,
    closed: Vec<Instant>,
    limited_at: Option<Instant>,
}

/// Answers `200` and keeps the connection. It closes on a path with "crash", and answers the first request with
/// "limited" in its path with `429` and `Retry-After: 1`.
async fn spawn_target() -> (Target, Arc<Mutex<Seen>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let shared = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let seen = shared.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        seen.lock().unwrap().closed.push(Instant::now());
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    if !raw.ends_with(b"\r\n\r\n") {
                        continue;
                    }
                    let path = String::from_utf8_lossy(&raw).split(' ').nth(1).unwrap().to_string();
                    raw.clear();
                    let limit = {
                        let mut seen = seen.lock().unwrap();
                        seen.requests.push((path.clone(), Instant::now()));
                        let limit = path.contains("limited") && seen.limited_at.is_none();
                        if limit {
                            seen.limited_at = Some(Instant::now());
                        }
                        limit
                    };
                    if path.contains("crash") {
                        return;
                    }
                    let answer: &[u8] = match limit {
                        true => b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Length: 0\r\n\r\n",
                        false => b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                    };
                    let _ = sock.write_all(answer).await;
                }
            });
        }
    });
    (Target::http("127.0.0.1", port), seen)
}

fn get(target: &Target, path: &str) -> RequestPlan {
    RequestPlan::new(target.clone(), WireRequest::get(path.to_string()))
}

fn job(workload: WorkloadSpec) -> ScanJobSpec {
    ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "remaining".into(),
        metadata: BTreeMap::new(),
        session_slots: Vec::new(),
        payload_sets: BTreeMap::new(),
        workload,
        execution: Default::default(),
        rate: RatePolicy::default().with_max_concurrency(2),
        safety: SafetyPolicy::disabled(),
        triggers: Vec::new(),
        retention: Default::default(),
    }
}

async fn ended(handle: &JobHandle) -> JobSnapshot {
    tokio::time::timeout(Duration::from_secs(20), handle.ended()).await.expect("the job ends")
}

#[test]
fn connections_are_kept_apart_by_client_certificate_and_trusted_roots() {
    let target = Target::https("example.test", 443);
    let key = |profile: &TlsProfile| PoolKey::from_target(&target, ProtocolPreference::Auto, None, Some(profile), None, None);
    let identity = |name: &str| TlsProfile {
        client_cert: Some(ClientCertConfig { cert_chain_pem: name.into(), private_key_pem: b"key".to_vec() }),
        ..TlsProfile::default()
    };
    assert_ne!(key(&identity("alice")), key(&identity("bob")), "another identity, another connection");
    assert_ne!(key(&identity("alice")), key(&TlsProfile::default()));
    assert_eq!(key(&identity("alice")), key(&identity("alice")));

    let trusting = |root: &str| TlsProfile { extra_root_certs_pem: vec![root.into()], ..TlsProfile::default() };
    assert_ne!(key(&trusting("root a")), key(&trusting("root b")), "the same number of roots, but others");
    let shown = format!("{:?}", key(&identity("alice")));
    assert!(!shown.contains("alice") && !shown.contains("97, 108, 105, 99, 101"), "the certificate isn't readable in the key: {shown}");
}

#[tokio::test(flavor = "multi_thread")]
async fn idle_connections_to_hosts_that_are_no_longer_used_are_closed() {
    let (first, seen) = spawn_target().await;
    let (second, _) = spawn_target().await;
    let engine = HttpEngineBuilder::new().with_idle_ttl(Duration::from_millis(200)).build().unwrap();
    assert_eq!(engine.send(get(&first, "/a")).await.unwrap().metrics.status_code, Some(200));
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert!(seen.lock().unwrap().closed.is_empty(), "nothing has used the pool since");

    // The first host is never asked again. A request to another one is what clears the pool.
    assert_eq!(engine.send(get(&second, "/b")).await.unwrap().metrics.status_code, Some(200));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(seen.lock().unwrap().closed.len(), 1, "the idle connection to the first host is closed");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_job_whose_results_cannot_be_stored_fails() {
    let (target, _) = spawn_target().await;
    let path = std::env::temp_dir().join(format!("engine-lost-{}.sqlite", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let sqlite = Arc::new(SqliteSink::open(&path).unwrap());
    // What a full disk or a damaged file does to every write.
    rusqlite::Connection::open(&path).unwrap().execute_batch("DROP TABLE exchanges").unwrap();

    let engine = HttpEngineBuilder::new().build().unwrap();
    let items = vec![get(&target, "/a"), get(&target, "/b"), get(&target, "/c")];
    let handle = engine.start_job(job(WorkloadSpec::Requests { items }), sqlite.clone()).await.unwrap();
    let snap = ended(&handle).await;
    assert_eq!((snap.state, snap.completed), (JobState::Failed, 3));
    let error = snap.error.unwrap();
    assert!(error.contains("3 results of the job could not be stored"), "{error}");
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_retry_after_holds_the_whole_job() {
    let (target, seen) = spawn_target().await;
    let mut spec = job(WorkloadSpec::Requests { items: (0..6).map(|i| get(&target, &format!("/limited/{i}"))).collect() });
    spec.safety = SafetyPolicy { min_rps_floor: 100.0, ..SafetyPolicy::safe_default() };
    let engine = HttpEngineBuilder::new().build().unwrap();
    let sink = Arc::new(MemorySink::new());
    let handle = engine.start_job(spec, sink.clone()).await.unwrap();
    let snap = ended(&handle).await;
    assert_eq!((snap.state, snap.completed), (JobState::Completed, 6));

    let seen = seen.lock().unwrap();
    let limited = seen.limited_at.unwrap();
    // Two were sent together before the answer came. The other four wait for the second that the server asked for.
    let during: Vec<_> = seen
        .requests
        .iter()
        .filter(|(_, at)| *at > limited + Duration::from_millis(100) && *at < limited + Duration::from_millis(900))
        .collect();
    assert!(during.is_empty(), "sent during the wait: {during:?}");
    assert_eq!(seen.requests.iter().filter(|(_, at)| *at >= limited + Duration::from_millis(900)).count(), 4);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_teardown_of_a_batch_runs_after_a_failed_setup() {
    let (target, seen) = spawn_target().await;
    let step = |id: &str, path: &str| FlowStep {
        id: id.into(),
        session_slot: None,
        action: StepAction::Send { plan: get(&target, path), bindings: Vec::new(), pin_connection_alias: None },
        extract: Vec::new(),
        transitions: Vec::new(),
    };
    let spec = job(WorkloadSpec::Batched {
        strategy: SyncStrategy::Concurrent { max_in_flight: 2 },
        rounds: 1,
        round_delay: Duration::ZERO,
        setup: vec![step("setup", "/crash")],
        items: vec![get(&target, "/item")],
        teardown: vec![step("teardown", "/undo")],
    });
    let engine = HttpEngineBuilder::new().build().unwrap();
    let handle = engine.start_job(spec, Arc::new(MemorySink::new())).await.unwrap();
    let snap = ended(&handle).await;
    assert_eq!(snap.state, JobState::Failed, "the setup failed, so the job did");
    let paths: Vec<String> = seen.lock().unwrap().requests.iter().map(|(p, _)| p.clone()).collect();
    assert!(paths.contains(&"/undo".to_string()) && !paths.contains(&"/item".to_string()), "{paths:?}");
}

/// A sink that stores nothing and says so when the job ends. It counts how often it was asked.
#[derive(Default)]
struct Losing {
    finished: Mutex<usize>,
}

#[async_trait::async_trait]
impl ExchangeSink for Losing {
    async fn on_exchange(&self, _record: Arc<ExchangeRecord>) -> Result<(), EngineError> {
        Ok(())
    }

    async fn finish_job(&self, _job_id: JobId) -> Result<(), EngineError> {
        *self.finished.lock().unwrap() += 1;
        Err(EngineError::Batch("2 results of the job could not be stored: disk full".into()))
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_job_that_failed_and_lost_results_says_both_and_every_sink_ends_it() {
    // Nothing listens here, so the batch fails, and so does the job.
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let target = Target::http("127.0.0.1", closed.port());
    let spec = job(WorkloadSpec::Batched {
        strategy: SyncStrategy::Concurrent { max_in_flight: 2 },
        rounds: 1,
        round_delay: Duration::ZERO,
        setup: vec![FlowStep {
            id: "setup".into(),
            session_slot: None,
            action: StepAction::Send { plan: get(&target, "/a"), bindings: Vec::new(), pin_connection_alias: None },
            extract: Vec::new(),
            transitions: Vec::new(),
        }],
        items: vec![get(&target, "/b")],
        teardown: Vec::new(),
    });
    let (first, second) = (Arc::new(Losing::default()), Arc::new(Losing::default()));
    let sink = Arc::new(FanoutSink::new(vec![first.clone(), second.clone()]));
    let engine = HttpEngineBuilder::new().build().unwrap();
    let snap = ended(&engine.start_job(spec, sink).await.unwrap()).await;
    assert_eq!(snap.state, JobState::Failed);
    let error = snap.error.unwrap();
    assert!(error.contains("could not be stored: disk full"), "{error}");
    assert!(error.len() > "batch error: 2 results of the job could not be stored: disk full".len() + 10, "the job's own error is there too: {error}");
    assert_eq!((*first.finished.lock().unwrap(), *second.finished.lock().unwrap()), (1, 1), "the second sink ends the job after the first failed");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_job_without_a_limit_steps_down_from_the_rate_at_which_it_sends() {
    // The start of a job: as many turns as it may have requests in flight, within a moment.
    let limiter = JobRateLimiter::new(RatePolicy::default());
    for _ in 0..10 {
        limiter.acquire_pace().await;
    }
    let after_burst = limiter.throttle(0.5, 1.0).await.unwrap();
    assert_eq!(after_burst, 25.0, "ten turns in a moment are not a rate, so the default of 50 is halved");

    // Twenty turns a second for a while.
    let limiter = JobRateLimiter::new(RatePolicy::default());
    for _ in 0..30 {
        limiter.acquire_pace().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let stepped = limiter.throttle(0.5, 1.0).await.unwrap();
    assert!((7.0..=11.0).contains(&stepped), "half of about 20 a second: {stepped}");
}
