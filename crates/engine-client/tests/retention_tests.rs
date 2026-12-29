//! Hashes, triggers and extractors see whole bodies, and a job stores what its policy says.

use std::collections::BTreeMap;
use std::io::Write;
use std::sync::Arc;
use std::time::{Duration, Instant};

use engine_client::{
    exchange_to_wasms_har, BucketOrder, ExchangeQueryFilter, ExchangeSink, GroupField, HttpEngine,
    HttpEngineBuilder, MemorySink, ProgramJobConfig, ScanContext, ScanProgram, SqliteSink,
};
use engine_core::{
    Attribution, Criterion, CriterionKind, ExchangeId, ExchangeRecord, JobId, JobState, RatePolicy,
    RawWireRetention, RequestOptions, RequestPlan, RetentionPolicy, SafetyPolicy, ScanJobSpec,
    SyncStrategy, Target, TriggerAction, TriggerRule, WireRequest, WorkloadSpec, SCAN_IR_VERSION,
};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// 300,000 bytes of JSON whose last field is `last`.
fn long_json(last: &str) -> Vec<u8> {
    format!(r#"{{"text": "{}", "{last}": 1}}"#, "x".repeat(300_000)).into_bytes()
}

async fn spawn_target() -> Target {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0u8; 65536];
                loop {
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    raw.extend_from_slice(&buf[..n]);
                    let text = String::from_utf8_lossy(&raw).into_owned();
                    let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
                    let length = head
                        .lines()
                        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length: ").map(str::to_string))
                        .map_or(0, |l| l.trim().parse::<usize>().unwrap());
                    if body.len() < length {
                        continue;
                    }
                    let path = head.split(' ').nth(1).unwrap().to_string();
                    raw.clear();
                    let (mime, extra, body) = match path.as_str() {
                        "/image" => ("image/png", "", vec![7u8; 1000]),
                        "/svg" => ("image/svg+xml", "", b"<svg/>".to_vec()),
                        "/gzip" => {
                            let mut e = flate2::write::GzEncoder::new(Vec::new(), Default::default());
                            e.write_all(&long_json("needle")).unwrap();
                            ("application/json", "Content-Encoding: gzip\r\n", e.finish().unwrap())
                        }
                        p => ("application/json", "", long_json(p.trim_start_matches('/'))),
                    };
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\n{extra}Content-Length: {}\r\n\r\n",
                        body.len()
                    );
                    if sock.write_all(head.as_bytes()).await.is_err() || sock.write_all(&body).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Target::http("127.0.0.1", port)
}

fn plan(target: &Target, path: &str) -> RequestPlan {
    let mut plan = RequestPlan::new(target.clone(), WireRequest::get(path.to_string()));
    plan.attribution = Attribution { interaction_id: Some(path.into()), ..Default::default() };
    plan
}

/// Runs a job with a trigger on "needle" and gives its records by path.
async fn run(workload: WorkloadSpec, retention: RetentionPolicy) -> BTreeMap<String, ExchangeRecord> {
    let sqlite = Arc::new(SqliteSink::open_in_memory().unwrap());
    let spec = ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "retention".into(),
        metadata: BTreeMap::new(),
        session_slots: Vec::new(),
        payload_sets: BTreeMap::new(),
        workload,
        execution: Default::default(),
        rate: RatePolicy::default(),
        safety: SafetyPolicy::disabled(),
        triggers: vec![TriggerRule {
            id: "needle".into(),
            criteria: vec![Criterion {
                kind: CriterionKind::Regex,
                context: Some("$response.body".into()),
                condition: "needle".into(),
            }],
            action: TriggerAction::PinEvidence,
        }],
        retention,
    };
    let engine = HttpEngineBuilder::new().build().unwrap();
    let handle = engine.start_job(spec, sqlite.clone()).await.unwrap();
    while matches!(handle.status().await.state, JobState::Pending | JobState::Running) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let rows = sqlite.query_summaries(&Default::default()).unwrap();
    rows.iter()
        .map(|row| {
            let rec = sqlite.get_exchange(&row.exchange_id).unwrap().unwrap();
            assert_eq!(row.body_truncated, rec.metrics.body_truncated);
            (row.interaction_id.clone().unwrap(), rec)
        })
        .collect()
}

fn requests(target: &Target, paths: &[&str]) -> WorkloadSpec {
    WorkloadSpec::Requests { items: paths.iter().map(|p| plan(target, p)).collect() }
}

fn body_len(rec: &ExchangeRecord) -> usize {
    rec.response.as_ref().unwrap().body.len()
}

#[tokio::test]
async fn hashes_and_triggers_cover_the_whole_body_and_the_stored_one_is_cut() {
    let target = spawn_target().await;
    let retention = RetentionPolicy { max_response_body_bytes: 10, preserve_pinned_full: false, ..Default::default() };
    let got = run(requests(&target, &["/needle", "/other", "/gzip"]), retention).await;

    for path in ["/needle", "/gzip"] {
        assert_eq!(got[path].trigger_hits.len(), 1, "{path}");
    }
    assert!(got["/other"].trigger_hits.is_empty());
    for (path, rec) in &got {
        assert_eq!(body_len(rec), 10, "{path}");
        assert!(rec.metrics.body_truncated);
        assert!(rec.metrics.structure_hash.is_some(), "{path}");
    }
    // They differ only after 300,000 bytes.
    assert_ne!(got["/needle"].metrics.structure_hash, got["/other"].metrics.structure_hash);
    assert_eq!(got["/needle"].metrics.structure_hash, got["/gzip"].metrics.structure_hash);

    let whole = long_json("needle");
    let har = exchange_to_wasms_har(&got["/gzip"], None, "test");
    assert_eq!(
        serde_json::to_value(&har.truncated).unwrap(),
        serde_json::json!([{
            "part": "response-body",
            "originalSize": whole.len(),
            "originalHash": format!("sha256:{}", hex::encode(Sha256::digest(&whole))),
        }])
    );
}

#[tokio::test]
async fn a_direct_send_hashes_the_whole_body_too() {
    let target = spawn_target().await;
    let engine = HttpEngineBuilder::new().build().unwrap();
    let a = engine.send(plan(&target, "/one")).await.unwrap();
    let b = engine.send(plan(&target, "/two")).await.unwrap();
    assert_eq!((body_len(&a), a.metrics.body_truncated), (256 * 1024, true));
    assert!(a.metrics.structure_hash.is_some());
    assert_ne!(a.metrics.structure_hash, b.metrics.structure_hash);
}

#[tokio::test]
async fn what_hit_a_trigger_is_kept_whole_with_its_wire_bytes() {
    let target = spawn_target().await;
    let retention = RetentionPolicy {
        max_response_body_bytes: 10,
        store_raw_wire: RawWireRetention::MatchedOnly,
        ..Default::default()
    };
    let got = run(requests(&target, &["/needle", "/other"]), retention).await;
    let (hit, other) = (&got["/needle"], &got["/other"]);
    assert_eq!(body_len(hit), long_json("needle").len());
    assert!(!hit.metrics.body_truncated);
    assert!(hit.request.raw_wire.is_some() && hit.response.as_ref().unwrap().raw_wire.is_some());
    assert_eq!(body_len(other), 10);
    assert!(other.request.raw_wire.is_none() && other.response.as_ref().unwrap().raw_wire.is_none());
    assert!(exchange_to_wasms_har(hit, None, "test").truncated.is_empty());
}

#[tokio::test]
async fn media_is_left_out_and_requests_are_cut_unless_the_policy_says_otherwise() {
    let target = spawn_target().await;
    let mut post = plan(&target, "/other");
    post.request = WireRequest::post("/other").with_body(vec![b'a'; 5000]);
    let mut own = plan(&target, "/own");
    own.options = RequestOptions { max_response_body_bytes: Some(20), capture_raw_wire: true, ..Default::default() };
    let work = || WorkloadSpec::Requests {
        items: vec![plan(&target, "/image"), plan(&target, "/svg"), post.clone(), own.clone()],
    };

    let got = run(work(), RetentionPolicy { max_request_body_bytes: 100, ..Default::default() }).await;
    assert_eq!((body_len(&got["/image"]), got["/image"].metrics.body_truncated), (0, true));
    assert_eq!(got["/image"].metrics.response_body_decoded_bytes, 1000);
    assert_eq!((body_len(&got["/svg"]), got["/svg"].metrics.body_truncated), (6, false));
    // The default limit, as before.
    assert_eq!(body_len(&got["/other"]), 256 * 1024);
    let sent = &got["/other"];
    let WireRequest::Structured { body, .. } = &sent.request.request else { panic!() };
    assert_eq!((body.len(), sent.metrics.request_body_bytes, sent.metrics.request_body_truncated), (100, 5000, true));
    assert_eq!(exchange_to_wasms_har(sent, None, "test").truncated[0].part, "request-body");
    // What a request asks for itself goes before the policy.
    assert_eq!(body_len(&got["/own"]), 20);
    assert!(got["/own"].request.raw_wire.is_some());

    let all = RetentionPolicy {
        omit_binary_bodies: false,
        max_response_body_bytes: 400_000,
        store_raw_wire: RawWireRetention::Always,
        ..Default::default()
    };
    let got = run(work(), all).await;
    assert_eq!(body_len(&got["/image"]), 1000);
    assert_eq!(body_len(&got["/other"]), long_json("other").len());
    assert!(got["/image"].request.raw_wire.is_some());
}

#[tokio::test]
async fn requests_released_together_follow_the_policy_too() {
    let target = spawn_target().await;
    let work = WorkloadSpec::Batched {
        strategy: SyncStrategy::Concurrent { max_in_flight: 2 },
        rounds: 1,
        round_delay: Duration::ZERO,
        setup: Vec::new(),
        items: vec![plan(&target, "/one"), plan(&target, "/two")],
        teardown: Vec::new(),
    };
    let got = run(work, RetentionPolicy { max_response_body_bytes: 10, ..Default::default() }).await;
    assert_eq!(got.len(), 2);
    assert!(got.values().all(|r| body_len(r) == 10 && r.metrics.structure_hash.is_some()));
}

#[tokio::test]
async fn a_summary_groups_by_any_combination_and_paging_stays_fast_at_100_000_rows() {
    let target = Target::http("127.0.0.1", 1);
    let sqlite = SqliteSink::open_in_memory().unwrap();
    let template = {
        let engine = HttpEngineBuilder::new().build().unwrap();
        engine.send(plan(&spawn_target().await, "/svg")).await.unwrap()
    };
    let job = JobId::new();
    for i in 0..100_000u64 {
        let mut rec = template.clone();
        rec.exchange_id = ExchangeId::new();
        rec.job_id = Some(job);
        rec.sequence = i;
        rec.target = target.clone();
        rec.attribution.test_case_id = Some(format!("test-{}", i % 2));
        rec.metrics.status_code = Some(if i == 70_001 { 500 } else { 404 });
        rec.metrics.structure_hash = Some(if i == 70_001 { 9 } else { 5 });
        rec.metrics.body_sha256[..8].copy_from_slice(&i.to_le_bytes());
        sqlite.on_exchange(Arc::new(rec)).await.unwrap();
    }
    sqlite.flush_sync().unwrap();
    let of_job = ExchangeQueryFilter { job_id: Some(job.prefixed()), ..Default::default() };

    let started = Instant::now();
    let sum = sqlite.summarize(&of_job, &[GroupField::TestCaseId, GroupField::Status, GroupField::StructureHash], BucketOrder::Desc).unwrap();
    let grouped = started.elapsed();
    assert_eq!((sum.total, sum.unique_bodies, sum.by_status["404"]), (100_000, 100_000, 99_999));
    let counts: Vec<_> = sum.buckets.iter().map(|b| (b.count, b.first_sequence)).collect();
    assert_eq!(counts, [(50_000, 0), (49_999, 1), (1, 70_001)]);
    assert_eq!(sum.buckets[2].key[&GroupField::Status], 500);
    let example = sqlite.get_exchange(&sum.buckets[2].first_exchange_id).unwrap().unwrap();
    assert_eq!(example.sequence, 70_001);

    // The rarest first, so that a limit doesn't hide them.
    let rarest = ExchangeQueryFilter { limit: Some(1), ..of_job.clone() };
    let sum = sqlite.summarize(&rarest, &[GroupField::Status], BucketOrder::Asc).unwrap();
    assert_eq!((sum.buckets.len(), sum.buckets[0].count, sum.buckets[0].first_sequence), (1, 1, 70_001));

    let page = |filter: ExchangeQueryFilter| {
        let started = Instant::now();
        let rows = sqlite.query_summaries(&filter).unwrap();
        (rows.iter().map(|r| r.sequence).collect::<Vec<_>>(), started.elapsed())
    };
    let (rows, by_cursor) = page(ExchangeQueryFilter { after_sequence: Some(98_999), limit: Some(500), ..of_job.clone() });
    assert_eq!((rows.len(), rows[0]), (500, 99_000));
    let (same, by_offset) = page(ExchangeQueryFilter { offset: Some(99_000), limit: Some(500), ..of_job.clone() });
    assert_eq!(same, rows);
    let (rest, _) = page(ExchangeQueryFilter { offset: Some(99_998), ..of_job.clone() });
    assert_eq!(rest, [99_998, 99_999]);
    let (odd, filtered) = page(ExchangeQueryFilter { structure_hash: Some(format!("{:#018x}", 9)), ..of_job });
    assert_eq!(odd, [70_001]);
    println!("grouped {grouped:?}, page by cursor {by_cursor:?}, by offset {by_offset:?}, by structure {filtered:?}");
    // Generous, for slow machines. They take a few milliseconds.
    assert!(by_cursor < Duration::from_millis(500), "{by_cursor:?}");
}

#[test]
fn a_cut_never_splits_a_character_and_leaves_other_bytes_alone() {
    for (text, max, end) in [("aé€😀", 1, 1), ("aé€😀", 2, 1), ("aé€😀", 3, 3), ("aé€😀", 5, 3), ("aé€😀", 9, 6), ("aé€😀", 99, 10)] {
        assert_eq!(engine_core::cut_point(text.as_bytes(), max), end, "{max}");
        assert!(std::str::from_utf8(&text.as_bytes()[..end]).is_ok());
    }
    // Not a character: a lead byte without the bytes it needs.
    assert_eq!(engine_core::cut_point(&[0xE2, 0x82, 0xFF, 0xFF], 2), 2);
    assert_eq!(engine_core::cut_point(&[0xFF; 10], 7), 7);
    assert_eq!(engine_core::cut_point("é".as_bytes(), 0), 0);
}

struct Sends(RequestPlan);

#[async_trait::async_trait]
impl ScanProgram for Sends {
    async fn run(&self, ctx: ScanContext) -> Result<(), engine_core::EngineError> {
        let rec = ctx.send(self.0.clone()).await?;
        assert_eq!(body_len(&rec), long_json("other").len(), "a program sees the whole body");
        Ok(())
    }
}

#[tokio::test]
async fn a_program_follows_its_retention_policy() {
    let target = spawn_target().await;
    let sink = Arc::new(MemorySink::new());
    let mut config = ProgramJobConfig::new("program").with_safety(SafetyPolicy::disabled());
    config.retention.max_response_body_bytes = 10;
    let engine = HttpEngineBuilder::new().build().unwrap();
    let handle = engine.start_program(config, Arc::new(Sends(plan(&target, "/other"))), sink.clone()).await.unwrap();
    handle.wait().await.unwrap();
    assert_eq!(sink.records_snapshot().iter().map(|r| body_len(r)).collect::<Vec<_>>(), [10]);
}

#[tokio::test]
async fn the_secrets_of_a_request_can_be_left_out() {
    let target = spawn_target().await;
    // The trigger matches, which otherwise keeps everything.
    let mut p = plan(&target, "/needle");
    p.request = WireRequest::post("/needle?password=in-the-query")
        .with_header("Authorization", "Basic in-a-header")
        .with_header("Content-Type", "application/json")
        .with_body("in-the-body");
    p.options.capture_raw_wire = true;
    let retention = RetentionPolicy { omit_request_secrets: true, store_raw_wire: RawWireRetention::Always, ..Default::default() };
    let got = run(WorkloadSpec::Requests { items: vec![p] }, retention).await;
    let stored = serde_json::to_string(&got["/needle"].request).unwrap();
    assert!(!stored.contains("in-") && got["/needle"].request.raw_wire.is_none(), "{stored}");
    assert!(stored.contains("/needle") && stored.contains("Authorization") && stored.contains("application/json"), "{stored}");
    assert!(got["/needle"].metrics.request_body_truncated && got["/needle"].response.is_some());
}
