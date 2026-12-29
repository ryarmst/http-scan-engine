//! Session slots: a payload wins over the session, cookies go where a browser sends them, and the
//! session can be read back. Also the settings that a job gives to all its requests.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engine_client::{header_placement, HttpEngine, HttpEngineBuilder, JobHandle, MemorySink, SqliteSink};
use engine_core::{
    CombinatorMode, Criterion, CriterionKind, EngineEvent, ExecutionPolicy, FlowSpec, FlowStep, InsertionPoint, JobState,
    LocatorScope, LocatorStep, PayloadSource, ProxyConfig, RatePolicy, RequestPlan, SafetyPolicy, ScanJobSpec, SessionPlacement,
    SessionSlotSpec, SessionSlotUpdate, SessionVerifyCheck, SlotConnectionAffinity, SlotCookie, StepAction,
    SyncStrategy, Target, TemplateTarget, WireRequest, WorkloadSpec, SCAN_IR_VERSION,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Log = Arc<Mutex<Vec<String>>>;

/// Records whole requests and answers with what `answer` makes of them: a status and more headers.
async fn server(answer: impl Fn(&str) -> (u16, String) + Send + Sync + 'static) -> (Target, Log) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Log::default();
    let shared = log.clone();
    let answer = Arc::new(answer);
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let (log, answer) = (shared.clone(), answer.clone());
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&raw).to_string();
                    let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
                    let length = head
                        .lines()
                        .find_map(|l| l.to_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap()))
                        .unwrap_or(0);
                    if body.len() < length {
                        continue;
                    }
                    raw.clear();
                    log.lock().unwrap().push(text.clone());
                    let (status, headers) = answer(&text);
                    let answer = format!("HTTP/1.1 {status} X\r\n{headers}Content-Length: 0\r\n\r\n");
                    let _ = sock.write_all(answer.as_bytes()).await;
                }
            });
        }
    });
    (Target::http("127.0.0.1", port), log)
}

fn status(condition: &str) -> Vec<Criterion> {
    vec![Criterion { kind: CriterionKind::Simple, context: None, condition: condition.into() }]
}

fn slot(placements: Vec<SessionPlacement>) -> SessionSlotSpec {
    SessionSlotSpec {
        slot_id: "alice".into(),
        state_id: None,
        placements,
        vars: BTreeMap::new(),
        cookies: Vec::new(),
        cookie_jar: true,
        connection_affinity: SlotConnectionAffinity::Pooled,
        expires_after_secs: None,
        refresh_margin_secs: None,
        suspect_expired: Vec::new(),
        verify_session: None,
        max_auth_retries: 2,
    }
}

fn cookie(name: &str, value: &str) -> SlotCookie {
    serde_json::from_value(serde_json::json!({ "name": name, "value": value, "domain": "127.0.0.1" })).unwrap()
}

fn place(step: LocatorStep, value: &str) -> SessionPlacement {
    SessionPlacement { target: InsertionPoint::simple("s", step), value: value.to_string().into(), origins: Vec::new() }
}

fn as_alice(mut plan: RequestPlan) -> RequestPlan {
    plan.options.session_slot = Some("alice".into());
    plan
}

fn get(target: &Target, path: &str) -> RequestPlan {
    as_alice(RequestPlan::new(target.clone(), WireRequest::get(path.to_string())))
}

fn job(slot: SessionSlotSpec, workload: WorkloadSpec) -> ScanJobSpec {
    ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "slots".into(),
        metadata: BTreeMap::new(),
        session_slots: vec![slot],
        payload_sets: BTreeMap::new(),
        workload,
        execution: Default::default(),
        rate: RatePolicy::default().with_max_concurrency(1),
        safety: SafetyPolicy::disabled(),
        triggers: Vec::new(),
        retention: Default::default(),
    }
}

fn fuzz(slot: SessionSlotSpec, base: RequestPlan, point: InsertionPoint, payloads: &[&str]) -> ScanJobSpec {
    let target = TemplateTarget {
        base,
        insertion_points: vec![point],
        payload_set_refs: vec!["p".into()],
        attack_mode: CombinatorMode::Sniper,
    };
    let mut spec = job(slot, WorkloadSpec::MultiTemplated { targets: vec![target], baseline: None });
    let items = payloads.iter().map(|p| p.to_string()).collect();
    spec.payload_sets.insert("p".into(), PayloadSource::Inline { sha256: None, items });
    spec
}

async fn start(spec: ScanJobSpec) -> (JobHandle, Arc<MemorySink>) {
    let sink = Arc::new(MemorySink::new());
    let handle = HttpEngineBuilder::new().build().unwrap().start_job(spec, sink.clone()).await.unwrap();
    (handle, sink)
}

async fn run(spec: ScanJobSpec) -> (JobHandle, Arc<MemorySink>) {
    let (handle, sink) = start(spec).await;
    for _ in 0..500 {
        if handle.status().await.state == JobState::Completed {
            return (handle, sink);
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{:?}", handle.status().await);
}

#[tokio::test]
async fn a_payload_wins_over_the_session() {
    let header = || LocatorStep::HeaderValue { name: "Authorization".into(), occurrence: None };
    let json = || LocatorStep::JsonPointer { pointer: "/token".into() };
    let query = || LocatorStep::QueryParam { name: "key".into(), occurrence: None };
    for (step, path, body) in [(header(), "/", ""), (query(), "/?key=x&b=1", ""), (json(), "/", r#"{"token":"x","b":1}"#)] {
        let (target, seen) = server(|_| (200, String::new())).await;
        let mut base = get(&target, path);
        if !body.is_empty() {
            base.request = WireRequest::post("/").with_header("Content-Type", "application/json").with_body(body);
        }
        let name = format!("{step:?}");
        let point = InsertionPoint::simple("p", step.clone());
        let spec = fuzz(slot(vec![place(step, "good")]), base, point, &["tampered"]);
        let built = HttpEngineBuilder::new().build().unwrap().expand_job(&spec).await.unwrap();
        let (_, sink) = run(spec).await;
        let sent = seen.lock().unwrap()[0].clone();
        assert!(sent.contains("tampered") && !sent.contains("good"), "{name}: {sent}");
        assert_eq!(&sink.records_snapshot()[0].applied_payloads[0].payload[..], b"tampered");
        assert!(format!("{:?}", built.requests[0].request).contains("tampered"), "{name}");
    }
}

#[tokio::test]
async fn a_payload_can_change_a_part_of_the_session() {
    let (target, seen) = server(|_| (200, String::new())).await;
    let point = InsertionPoint::simple("p", LocatorStep::CookieValue { name: "a".into() })
        .with_op(engine_core::InsertionOp::Append);
    let mut alice = slot(Vec::new());
    alice.cookies = vec![cookie("a", "1"), cookie("b", "2")];
    run(fuzz(alice, get(&target, "/"), point, &["x"])).await;
    let sent = seen.lock().unwrap()[0].clone();
    assert!(sent.contains("a=1x; b=2"), "{sent}");
}

#[tokio::test]
async fn a_payload_that_changes_the_path_gets_the_cookies_of_that_path() {
    let (target, seen) = server(|_| (200, "Set-Cookie: site=new; Path=/\r\n".into())).await;
    let mut alice = slot(Vec::new());
    alice.cookies = vec![cookie("site", "1"), SlotCookie { path: "/shop".into(), ..cookie("shop", "2") }, SlotCookie { path: "/admin".into(), ..cookie("admin", "3") }];
    // Without verify_session, a payload that changes the session is refused. This one doesn't.
    alice.suspect_expired = status("$statusCode == 401");
    let point = InsertionPoint::simple("p", LocatorStep::RegexGroup { scope: LocatorScope::Target, pattern: "^/([^/]+)/".into(), group: 1 });
    let spec = fuzz(alice, get(&target, "/shop/x"), point, &["admin", "shop", "other"]);
    let built = HttpEngineBuilder::new().build().unwrap().expand_job(&spec).await.unwrap();
    assert!(format!("{:?}", built.requests[0].request).contains("site=1; admin=3"), "{:?}", built.requests[0].request);
    let (handle, _) = run(spec).await;
    let sent = seen.lock().unwrap().join("\n");
    let cookies: Vec<_> = sent.lines().filter(|l| l.to_ascii_lowercase().starts_with("cookie:")).map(|l| l[7..].trim().to_string()).collect();
    assert_eq!(cookies, ["site=1; admin=3", "site=new; shop=2", "site=new"]);
    assert_eq!(handle.session_slot("alice").await.unwrap().cookies.iter().find(|c| c.name == "site").unwrap().value, "new");
}

#[tokio::test]
async fn of_two_cookies_with_one_name_the_one_for_the_host_wins() {
    let (target, seen) = server(|_| (200, String::new())).await;
    let mut alice = slot(Vec::new());
    alice.cookies = vec![cookie("a", "host"), SlotCookie { domain: ".127.0.0.1".into(), ..cookie("a", "wide") }];
    run(job(alice, WorkloadSpec::Requests { items: vec![get(&target, "/")] })).await;
    let sent = seen.lock().unwrap()[0].clone();
    assert!(sent.contains("a=host") && !sent.contains("wide"), "{sent}");
}

#[tokio::test]
async fn a_placement_for_an_unreadable_origin_is_refused() {
    let (target, _) = server(|_| (200, String::new())).await;
    let bad = || SessionPlacement { origins: vec!["api.shop.example".into()], ..place(LocatorStep::HeaderValue { name: "X".into(), occurrence: None }, "1") };
    let engine = HttpEngineBuilder::new().build().unwrap();
    let work = || WorkloadSpec::Requests { items: vec![get(&target, "/")] };
    let refused = engine.start_job(job(slot(vec![bad()]), work()), Arc::new(MemorySink::new())).await.err().unwrap();
    assert!(refused.to_string().contains("api.shop.example"), "{refused}");
    let (handle, _) = run(job(slot(Vec::new()), work())).await;
    let update = SessionSlotUpdate { placements: Some(vec![bad()]), ..Default::default() };
    assert!(handle.update_session_slot("alice", update, true).await.is_err());
}

/// Accepts one token, and answers every request with a cookie that has the path as its value.
fn checked(good: Arc<Mutex<String>>) -> impl Fn(&str) -> (u16, String) {
    move |raw| {
        let ok = raw.contains(&format!("Bearer {}\r\n", good.lock().unwrap()));
        (if ok { 200 } else { 401 }, format!("Set-Cookie: s={}; Path=/\r\n", raw.split(' ').nth(1).unwrap()))
    }
}

fn verified(target: &Target, token: &'static str) -> SessionSlotSpec {
    let mut s = slot(vec![header_placement(b"Authorization", token)]);
    s.cookies = vec![cookie("s", "mine")];
    s.suspect_expired = status("$statusCode == 401");
    let request = RequestPlan::new(target.clone(), WireRequest::get("/me"));
    s.verify_session = Some(SessionVerifyCheck { request, valid_criteria: status("$statusCode == 200") });
    s
}

fn authorization() -> InsertionPoint {
    InsertionPoint::simple("p", LocatorStep::HeaderValue { name: "Authorization".into(), occurrence: None })
}

#[tokio::test]
async fn a_refused_payload_is_not_an_expired_session() {
    let (target, seen) = server(checked(Arc::new(Mutex::new("good".into())))).await;
    let spec = fuzz(verified(&target, "Bearer good"), get(&target, "/x"), authorization(), &["Bearer bad", "Bearer worse"]);
    let (handle, sink) = run(spec).await;
    assert!(sink.records_snapshot().iter().all(|r| r.metrics.status_code == Some(401)));
    let state = handle.session_slot("alice").await.unwrap();
    // The refused requests got a cookie as well, but only the check had the real session.
    assert_eq!((state.paused, state.cookies[0].value.as_str()), (None, "/me"));
    assert_eq!(seen.lock().unwrap().iter().filter(|r| r.starts_with("GET /me")).count(), 2);

    let mut unsure = verified(&target, "Bearer good");
    unsure.verify_session = None;
    let engine = HttpEngineBuilder::new().build().unwrap();
    let spec = fuzz(unsure.clone(), get(&target, "/x"), authorization(), &["Bearer bad"]);
    let refused = engine.start_job(spec, Arc::new(MemorySink::new())).await.err().unwrap().to_string();
    assert!(refused.contains("verify_session"), "{refused}");
    // Elsewhere in the request, a payload is no reason to ask for the check.
    let point = InsertionPoint::simple("p", LocatorStep::QueryParam { name: "q".into(), occurrence: None });
    assert!(engine.expand_job(&fuzz(unsure, get(&target, "/x?q=1"), point, &["a"])).await.is_ok());
}

#[tokio::test]
async fn a_session_that_ends_during_such_a_job_is_renewed_and_the_payload_stays() {
    let good = Arc::new(Mutex::new("good".to_string()));
    let (target, seen) = server(checked(good.clone())).await;
    *good.lock().unwrap() = "fresh".into();
    let (handle, sink) = start(fuzz(verified(&target, "Bearer good"), get(&target, "/x"), authorization(), &["Bearer bad"])).await;
    let mut events = handle.subscribe();
    let expired = async {
        loop {
            if let Ok(EngineEvent::SlotAuthExpired { .. }) = events.recv().await {
                return;
            }
        }
    };
    if handle.session_slot("alice").await.unwrap().paused.is_none() {
        tokio::time::timeout(Duration::from_secs(5), expired).await.expect("the end of the session was not noticed");
    }
    let update = SessionSlotUpdate {
        placements: Some(vec![header_placement(b"Authorization", "Bearer fresh")]),
        cookies: Some(vec![cookie("other", "new")]),
        ..Default::default()
    };
    handle.update_session_slot("alice", update, true).await.unwrap();
    while handle.status().await.state != JobState::Completed {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(sink.records_snapshot().len(), 1);
    let last = seen.lock().unwrap().iter().rfind(|r| r.starts_with("GET /x")).unwrap().clone();
    // The renewal replaced all cookies.
    assert!(last.contains("Bearer bad") && last.contains("other=new") && !last.contains("s="), "{last}");
}

#[tokio::test]
async fn a_changing_cookie_can_be_read_back_after_the_job() {
    let (target, seen) = server(|raw| {
        let n: u32 = raw.split("s=").nth(1).and_then(|v| v.split([';', '\r']).next()).map_or(0, |v| v.parse().unwrap());
        (200, format!("Set-Cookie: s={}; Path=/; HttpOnly\r\nSet-Cookie: gone=; Max-Age=0; Path=/\r\n", n + 1))
    })
    .await;
    let mut alice = slot(Vec::new());
    alice.cookies = vec![cookie("s", "1"), cookie("gone", "x")];
    let items = ["/a", "/b", "/c"].map(|p| get(&target, p)).to_vec();
    let (handle, _) = run(job(alice.clone(), WorkloadSpec::Requests { items: items.clone() })).await;
    let state = handle.session_slot("alice").await.unwrap();
    let left: Vec<_> = state.cookies.iter().map(|c| (c.name.as_str(), c.value.as_str(), c.http_only)).collect();
    assert_eq!(left, [("s", "4", true)]);
    assert!(!seen.lock().unwrap()[1].contains("gone"));
    assert!(handle.session_slot("bob").await.is_err());

    // Without a jar, the cookies are sent as they were given.
    alice.cookie_jar = false;
    let (handle, _) = run(job(alice.clone(), WorkloadSpec::Requests { items })).await;
    assert_eq!(handle.session_slot("alice").await.unwrap().cookies, alice.cookies);
}

#[tokio::test]
async fn a_placement_can_be_for_some_origins_only() {
    let (one, at_one) = server(|_| (200, String::new())).await;
    let (two, at_two) = server(|_| (200, String::new())).await;
    let mut token = header_placement(b"Authorization", "Bearer good");
    token.origins = vec![one.origin_url()];
    let items = vec![get(&one, "/"), get(&two, "/")];
    run(job(slot(vec![token]), WorkloadSpec::Requests { items })).await;
    assert!(at_one.lock().unwrap()[0].contains("Bearer good"));
    assert!(!at_two.lock().unwrap()[0].contains("Bearer"));
}

/// Forwards one CONNECT tunnel per connection and counts them.
async fn proxy() -> (ProxyConfig, Log) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let log = Log::default();
    let shared = log.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let log = shared.clone();
            tokio::spawn(async move {
                let mut raw = Vec::new();
                while !raw.ends_with(b"\r\n\r\n") {
                    raw.push(sock.read_u8().await.unwrap());
                }
                let text = String::from_utf8_lossy(&raw).to_string();
                log.lock().unwrap().push(text.clone());
                let mut to = tokio::net::TcpStream::connect(text.split(' ').nth(1).unwrap()).await.unwrap();
                sock.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                let _ = tokio::io::copy_bidirectional(&mut sock, &mut to).await;
            });
        }
    });
    let config = serde_json::json!({ "kind": "http_connect", "host": "127.0.0.1", "port": address.port() });
    (serde_json::from_value(config).unwrap(), log)
}

#[tokio::test]
async fn the_proxy_of_a_job_is_used_for_everything_it_sends() {
    let (target, _) = server(checked(Arc::new(Mutex::new("good".into())))).await;
    let step = |pin: Option<&str>| {
        WorkloadSpec::Flow(FlowSpec {
            initial_vars: BTreeMap::new(),
            cookie_jar: Default::default(),
            iterate_payloads: None,
            baseline: None,
            max_steps_per_run: 8,
            steps: vec![FlowStep {
                id: "1".into(),
                session_slot: None,
                action: StepAction::Send { plan: get(&target, "/"), bindings: Vec::new(), pin_connection_alias: pin.map(String::from) },
                extract: Vec::new(),
                transitions: Vec::new(),
            }],
            teardown: Vec::new(),
        })
    };
    let batch = |strategy| WorkloadSpec::Batched {
        strategy,
        rounds: 1,
        round_delay: Duration::ZERO,
        setup: Vec::new(),
        items: vec![get(&target, "/")],
        teardown: Vec::new(),
    };
    for workload in [
        WorkloadSpec::Requests { items: vec![get(&target, "/")] },
        batch(SyncStrategy::Concurrent { max_in_flight: 1 }),
        batch(SyncStrategy::h1_last_byte_sync()),
        step(None),
        step(Some("pinned")),
    ] {
        let kind = format!("{workload:?}").chars().take(60).collect::<String>();
        let (config, tunnels) = proxy().await;
        let mut spec = job(slot(Vec::new()), workload);
        spec.execution = ExecutionPolicy { proxy: Some(config), ..Default::default() };
        run(spec).await;
        assert_eq!(tunnels.lock().unwrap().len(), 1, "{kind}");
    }

    // The session check goes through it as well. It uses the same connection, so the target is another one.
    let (elsewhere, _) = server(checked(Arc::new(Mutex::new("good".into())))).await;
    let (config, tunnels) = proxy().await;
    let mut spec = fuzz(verified(&elsewhere, "Bearer good"), get(&target, "/x"), authorization(), &["Bearer bad"]);
    spec.execution = ExecutionPolicy { proxy: Some(config), ..Default::default() };
    run(spec).await;
    assert_eq!(tunnels.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn the_timeouts_of_a_job_apply_unless_a_request_has_its_own() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = Target::http("127.0.0.1", listener.local_addr().unwrap().port());
    let mut own = get(&target, "/");
    own.options.timeouts.read = Duration::from_millis(400);
    let mut spec = job(slot(Vec::new()), WorkloadSpec::Requests { items: vec![get(&target, "/"), own] });
    let timeouts = engine_core::TimeoutConfig { read: Duration::from_millis(50), ..Default::default() };
    spec.execution = ExecutionPolicy { timeouts: Some(timeouts), ..Default::default() };
    let (_, sink) = run(spec).await;
    let took: Vec<_> = sink.records_snapshot().iter().map(|r| r.metrics.timings.total).collect();
    assert!(took[0] < Duration::from_millis(350) && took[1] >= Duration::from_millis(390), "{took:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn only_the_owner_can_read_the_results() {
    use std::os::unix::fs::PermissionsExt;
    let folder = std::env::temp_dir().join(format!("engine-{}", engine_core::JobId::new().prefixed()));
    std::fs::create_dir(&folder).unwrap();
    let path = folder.join("engine.sqlite");
    std::fs::write(&path, "").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let sink = SqliteSink::open(&path).unwrap();
    sink.save_checkpoint(engine_core::JobId::new(), "x", "running", 0, "{}").unwrap();
    let files: Vec<_> = std::fs::read_dir(&folder).unwrap().map(|f| f.unwrap()).collect();
    assert!(files.len() >= 2, "{files:?}");
    for f in files {
        assert_eq!(f.metadata().unwrap().permissions().mode() & 0o777, 0o600, "{f:?}");
    }
    std::fs::remove_dir_all(folder).unwrap();
}
