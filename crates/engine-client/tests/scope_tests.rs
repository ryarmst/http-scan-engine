//! A job connects only to what its scope allows, whatever a request line, a redirect or a payload says.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use engine_client::{ExchangeQueryFilter, ExchangeSink, HttpEngine, HttpEngineBuilder, SqliteSink};
use engine_core::{
    CombinatorMode, ExchangeRecord, FlowSpec, FlowStep, InsertionPoint, JobSnapshot, JobState, LocatorStep, LocatorScope, DerivedField, DerivedFunction,
    PayloadSource, RatePolicy, RedirectPolicy, RequestPlan, SafetyClass, SafetyPolicy, ScanJobSpec, ScopeGuardrail,
    StepAction, SyncStrategy, Target, TemplateTarget, WireRequest, WorkloadSpec, SCAN_IR_VERSION,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

type Log = Arc<Mutex<Vec<String>>>;

/// Records whole requests. `/to/<status>/<location>` redirects, and everything else gets `200`.
async fn server() -> (Target, Log) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Log::default();
    let shared = log.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let log = shared.clone();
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
                    let path = head.split(' ').nth(1).unwrap().to_string();
                    let to = path.split_once("/to/").and_then(|(_, to)| to.split_once('/'));
                    let answer = match to {
                        Some((status, location)) => {
                            format!("HTTP/1.1 {status} Moved\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n")
                        }
                        None => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".into(),
                    };
                    log.lock().unwrap().push(text);
                    let _ = sock.write_all(answer.as_bytes()).await;
                }
            });
        }
    });
    (Target::http("127.0.0.1", port), log)
}

fn lines(log: &Log) -> Vec<String> {
    log.lock().unwrap().iter().map(|r| r.split(" HTTP").next().unwrap().to_string()).collect()
}

fn get(target: &Target, path: impl Into<String>) -> RequestPlan {
    RequestPlan::new(target.clone(), WireRequest::get(path.into()))
}

fn following(mut plan: RequestPlan) -> RequestPlan {
    plan.options.redirects = RedirectPolicy::Follow { max_hops: 3, preserve_auth_cross_origin: false };
    plan
}

fn only(target: &Target) -> Vec<String> {
    vec![format!("^{}/", target.origin_url().replace('.', "\\."))]
}

fn job(allowed: &Target, workload: WorkloadSpec) -> ScanJobSpec {
    ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "scope".into(),
        metadata: BTreeMap::new(),
        session_slots: Vec::new(),
        payload_sets: BTreeMap::new(),
        workload,
        execution: Default::default(),
        rate: RatePolicy { requests_per_second: None, ..Default::default() },
        safety: SafetyPolicy { scope_allowlist: only(allowed), ..Default::default() },
        triggers: Vec::new(),
        retention: Default::default(),
    }
}

async fn run(spec: ScanJobSpec) -> (JobSnapshot, Vec<ExchangeRecord>) {
    let sink = Arc::new(SqliteSink::open_in_memory().unwrap());
    let handle = HttpEngineBuilder::new().build().unwrap().start_job(spec, sink.clone()).await.unwrap();
    while matches!(handle.status().await.state, JobState::Pending | JobState::Running) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let snap = handle.status().await;
    sink.flush().await.unwrap();
    let rows = sink.query_summaries(&ExchangeQueryFilter::default()).unwrap();
    let records = rows.iter().map(|r| sink.get_exchange(&r.exchange_id).unwrap().unwrap()).collect();
    (snap, records)
}

#[tokio::test]
async fn a_redirect_out_of_scope_is_recorded_and_not_followed() {
    let (inside, seen) = server().await;
    let (outside, reached) = server().await;
    let away = [
        format!("/to/302/{}/oos", outside.origin_url()),
        format!("/to/302///127.0.0.1:{}/oos", outside.port),
        format!("/to/307/{}/oos", outside.origin_url()),
        "/to/302/ftp://127.0.0.1/oos".into(),
        "/to/302/http://[".into(),
    ];
    let items = away.iter().map(|p| following(get(&inside, p.clone()))).collect();
    let (snap, records) = run(job(&inside, WorkloadSpec::Requests { items })).await;
    assert_eq!(lines(&reached), [""; 0]);
    assert_eq!((snap.completed, lines(&seen).len()), (5, 5));
    for r in records {
        assert!(matches!(r.metrics.status_code, Some(302 | 307)));
        assert!(r.metrics.redirect_refused.is_some(), "{:?}", r.metrics.redirect_location);
    }
}

#[tokio::test]
async fn an_exclusion_holds_for_a_redirect() {
    let (target, seen) = server().await;
    let mut spec = job(&target, WorkloadSpec::Requests { items: vec![following(get(&target, "/to/302//admin/x"))] });
    spec.safety.scope_excludes = vec!["/admin/".into()];
    // The first address has the excluded text too, so only the redirect may decide.
    spec.safety.scope_excludes = vec![r"^http://[^/]+/admin/".into()];
    let (_, records) = run(spec).await;
    assert_eq!(lines(&seen), ["GET /to/302//admin/x"]);
    assert!(records[0].metrics.redirect_refused.as_deref().unwrap().contains("scope_excludes"));
}

#[tokio::test]
async fn a_redirect_is_resolved_as_a_browser_does() {
    let (target, seen) = server().await;
    let engine = HttpEngineBuilder::new().build().unwrap();
    for (from, to) in [("/a/to/302/dest", "/a/to/302/dest"), ("/a/to/302/?q=1", "/a/to/302/?q=1"), ("/a/to/302//dest", "/dest"), ("/a/to/302/../b", "/a/b")] {
        seen.lock().unwrap().clear();
        let mut plan = following(get(&target, from));
        plan.options.redirects = RedirectPolicy::Follow { max_hops: 1, preserve_auth_cross_origin: false };
        engine.send(plan).await.unwrap();
        assert_eq!(lines(&seen)[1], format!("GET {to}"), "{from}");
    }
}

#[tokio::test]
async fn only_307_and_308_repeat_the_method_and_body() {
    let (target, seen) = server().await;
    let engine = HttpEngineBuilder::new().build().unwrap();
    for (status, method, body) in [(301, "GET", ""), (302, "GET", ""), (303, "GET", ""), (307, "POST", "a=1"), (308, "POST", "a=1")] {
        seen.lock().unwrap().clear();
        let request = WireRequest::post(format!("/to/{status}//end")).with_header("Content-Type", "x/y").with_body("a=1");
        engine.send(following(RequestPlan::new(target.clone(), request))).await.unwrap();
        let last = seen.lock().unwrap()[1].clone();
        assert!(last.starts_with(&format!("{method} /end ")) && last.ends_with(&format!("\r\n\r\n{body}")), "{status}: {last}");
        assert_eq!(last.contains("x/y"), !body.is_empty(), "{status}: {last}");
    }
    let head = following(RequestPlan::new(target.clone(), WireRequest::method("HEAD", "/to/302//end")));
    engine.send(head).await.unwrap();
    assert_eq!(lines(&seen).last().unwrap(), "HEAD /end");
}

#[tokio::test]
async fn another_host_gets_no_credentials() {
    let (first, _) = server().await;
    let (second, seen) = server().await;
    let engine = HttpEngineBuilder::new().build().unwrap();
    let request = WireRequest::get(format!("/to/302/{}/x", second.origin_url()))
        .with_header("X-Api-Key", "secret")
        .with_header("Cookie", "s=secret")
        .with_header("Accept", "text/plain");
    engine.send(following(RequestPlan::new(first.clone(), request))).await.unwrap();
    let got = seen.lock().unwrap()[0].clone();
    assert!(got.contains("text/plain") && !got.contains("secret"), "{got}");
}

#[tokio::test]
async fn the_address_that_counts_is_the_one_connected_to() {
    let (inside, _) = server().await;
    let (outside, reached) = server().await;
    let sneaky = format!("{}/abs", inside.origin_url());
    let send = |pin: Option<&str>| {
        WorkloadSpec::Flow(FlowSpec {
            initial_vars: BTreeMap::new(),
            cookie_jar: Default::default(),
            iterate_payloads: None,
            baseline: None,
            max_steps_per_run: 8,
            steps: vec![FlowStep {
                id: "1".into(),
                session_slot: None,
                action: StepAction::Send {
                    plan: get(&outside, sneaky.clone()),
                    bindings: Vec::new(),
                    pin_connection_alias: pin.map(String::from),
                },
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
        items: vec![get(&outside, sneaky.clone()), get(&outside, "/plain")],
        teardown: Vec::new(),
    };
    let point = InsertionPoint::simple("line", LocatorStep::RegexGroup { scope: LocatorScope::Target, pattern: "^(.*)$".into(), group: 1 });
    let template = WorkloadSpec::MultiTemplated {
        targets: vec![TemplateTarget {
            base: get(&outside, "/x"),
            insertion_points: vec![point],
            payload_set_refs: vec!["p".into()],
            attack_mode: CombinatorMode::Sniper,
        }],
        baseline: None,
    };
    for workload in [
        WorkloadSpec::Requests { items: vec![get(&outside, sneaky.clone()), get(&outside, sneaky.replace("http", "HTTP"))] },
        batch(SyncStrategy::Concurrent { max_in_flight: 2 }),
        batch(SyncStrategy::h1_last_byte_sync()),
        send(None),
        send(Some("pinned")),
        template,
    ] {
        let kind = format!("{workload:?}").split(' ').next().unwrap().to_string();
        let mut spec = job(&inside, workload);
        spec.payload_sets.insert("p".into(), PayloadSource::Inline { sha256: None, items: vec![sneaky.clone()] });
        let (snap, _) = run(spec).await;
        assert_eq!((lines(&reached), snap.completed), (Vec::<String>::new(), 0), "{kind}");
        assert!(snap.blocked > 0, "{kind}: {snap:?}");
    }
}

#[tokio::test]
async fn a_derived_field_cannot_lead_out_of_the_scope() {
    let (target, seen) = server().await;
    let derived = DerivedField {
        target: InsertionPoint::simple("d", LocatorStep::RegexGroup { scope: LocatorScope::Target, pattern: "^/(.*)$".into(), group: 1 }),
        function: DerivedFunction::RandomHex { bytes: 4 },
    };
    for strategy in [SyncStrategy::Concurrent { max_in_flight: 2 }, SyncStrategy::h1_last_byte_sync(), SyncStrategy::Http2SinglePacket { warm_ping: false, use_tcp_cork: false, final_frame_split_bytes: 1 }, SyncStrategy::Http3Burst] {
        let kind = format!("{strategy:?}");
        let mut item = get(&target, "/allowed");
        item.derived_fields = vec![derived.clone()];
        let work = WorkloadSpec::Batched { strategy, rounds: 1, round_delay: Duration::ZERO, setup: Vec::new(), items: vec![item], teardown: Vec::new() };
        let mut spec = job(&target, work);
        spec.safety.scope_allowlist = vec![format!("^{}/allowed$", target.origin_url())];
        let (snap, _) = run(spec).await;
        assert_eq!((lines(&seen), snap.completed), (Vec::<String>::new(), 0), "{kind}");
        assert!(snap.blocked > 0, "{kind}: {snap:?}");
    }
}

#[tokio::test]
async fn another_host_in_the_request_line_is_sent_to_the_allowed_one() {
    let (inside, seen) = server().await;
    let (snap, _) = run(job(&inside, WorkloadSpec::Requests { items: vec![get(&inside, "http://internal.example/x")] })).await;
    assert_eq!((snap.completed, lines(&seen)), (1, vec!["GET http://internal.example/x".to_string()]));
}

#[tokio::test]
async fn a_job_can_be_built_without_sending_it() {
    let (target, seen) = server().await;
    let point = InsertionPoint::simple("id", LocatorStep::QueryParam { name: "id".into(), occurrence: None });
    let template = |base| TemplateTarget {
        base,
        insertion_points: vec![point.clone()],
        payload_set_refs: vec!["p".into()],
        attack_mode: CombinatorMode::Sniper,
    };
    let workload = WorkloadSpec::MultiTemplated { targets: vec![template(get(&target, "/x?id=1"))], baseline: None };
    let mut spec = job(&target, workload);
    spec.payload_sets.insert("p".into(), PayloadSource::Inline { sha256: None, items: vec!["a".into(), "b".into()] });
    let engine = HttpEngineBuilder::new().build().unwrap();
    let built = engine.expand_job(&spec).await.unwrap();
    let urls: Vec<_> = built.requests.iter().map(|r| (r.attribution.payload_index, r.effective_url())).collect();
    let url = |v| format!("{}/x?id={v}", target.origin_url());
    assert_eq!(urls, [(Some(0), url("a")), (Some(1), url("b"))]);
    assert_eq!(lines(&seen), [""; 0]);

    let flow = WorkloadSpec::Flow(FlowSpec {
        initial_vars: BTreeMap::new(),
        cookie_jar: Default::default(),
        iterate_payloads: None,
        baseline: None,
        max_steps_per_run: 1,
        steps: Vec::new(),
        teardown: Vec::new(),
    });
    assert!(engine.expand_job(&job(&target, flow)).await.is_err());
}

#[tokio::test]
async fn limits_can_only_be_added() {
    let (inside, _) = server().await;
    let (outside, reached) = server().await;
    let limit = |t: &Target| ScopeGuardrail::new(&only(t), &[], SafetyClass::Safe).unwrap();
    let engine = HttpEngineBuilder::new().with_scope_guardrail(limit(&inside)).build().unwrap();
    let narrower = engine.within(limit(&outside));
    for target in [&inside, &outside] {
        assert!(narrower.send(get(target, "/x")).await.is_err());
    }
    let ws = engine.connect_ws(&outside, "/ws", Default::default(), Default::default()).await;
    assert!(ws.is_err());
    assert_eq!(lines(&reached), [""; 0]);
}
