//! Which requests a template gives, in which order, and that they aren't all built at once.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use engine_client::{HttpEngine, HttpEngineBuilder, MemorySink, SqliteSink};
use engine_core::{
    BaselinePolicy, CombinatorMode, InsertionPoint, LocatorStep, PayloadSource, RatePolicy, RequestPlan, SafetyPolicy,
    ScanJobSpec, Target, TemplateTarget, WireRequest, WorkloadSpec, SCAN_IR_VERSION,
};

fn words(items: &[&str]) -> PayloadSource {
    PayloadSource::Inline { sha256: None, items: items.iter().map(|s| s.to_string()).collect() }
}

fn range(start: i64, end: i64, step: i64) -> PayloadSource {
    PayloadSource::IntRange { start, end, step }
}

fn target(path: &str, params: &[&str], sets: &[&str], attack_mode: CombinatorMode) -> TemplateTarget {
    TemplateTarget {
        base: RequestPlan::new(Target::http("127.0.0.1", 9), WireRequest::get(path.to_string())),
        insertion_points: params
            .iter()
            .map(|p| InsertionPoint::simple(*p, LocatorStep::QueryParam { name: (*p).into(), occurrence: None }))
            .collect(),
        payload_set_refs: sets.iter().map(|s| s.to_string()).collect(),
        attack_mode,
    }
}

fn job(sets: Vec<(&str, PayloadSource)>, targets: Vec<TemplateTarget>, baseline: Option<BaselinePolicy>) -> ScanJobSpec {
    ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "expansion".into(),
        metadata: BTreeMap::new(),
        session_slots: Vec::new(),
        payload_sets: sets.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
        workload: WorkloadSpec::MultiTemplated { targets, baseline },
        execution: Default::default(),
        rate: RatePolicy::default(),
        safety: SafetyPolicy::disabled(),
        triggers: Vec::new(),
        retention: Default::default(),
    }
}

/// Each request as its query, the payload's set and position, and `*` for a baseline.
async fn expand(spec: &ScanJobSpec) -> Vec<String> {
    let engine = HttpEngineBuilder::new().build().unwrap();
    let built = engine.expand_job(spec).await.unwrap();
    built
        .requests
        .iter()
        .map(|r| {
            let WireRequest::Structured { target, .. } = &r.request else { panic!("{r:?}") };
            let path = String::from_utf8_lossy(target).split_once('?').unwrap().1.to_string();
            match (&r.attribution.payload_set_id, r.attribution.payload_index) {
                (Some(set), Some(i)) => format!("{path} {} {set}{i}", r.attribution.parameter_name.as_deref().unwrap()),
                _ => format!("{path}{}", if r.attribution.is_baseline { " *" } else { "" }),
            }
        })
        .collect()
}

#[tokio::test]
async fn each_mode_gives_its_requests_in_order() {
    let sets = || vec![("w", words(&["x", "y", "z"])), ("n", range(7, 8, 1)), ("none", words(&[]))];
    let one = |params: &[&str], refs: &[&str], mode| job(sets(), vec![target("/?a=1&b=2", params, refs, mode)], None);

    assert_eq!(expand(&one(&["a", "b"], &["w"], CombinatorMode::Sniper)).await, ["a=x&b=2 a w0", "a=y&b=2 a w1", "a=z&b=2 a w2", "a=1&b=x b w0", "a=1&b=y b w1", "a=1&b=z b w2"]);
    assert_eq!(expand(&one(&["a", "b"], &["n"], CombinatorMode::BatteringRam)).await, ["a=7&b=7 a n0", "a=8&b=8 a n1"]);
    assert_eq!(expand(&one(&["a", "b"], &["w", "n"], CombinatorMode::Pitchfork)).await, ["a=x&b=7 a n0", "a=y&b=8 a n1"]);
    assert_eq!(expand(&one(&["a", "b"], &["w", "n"], CombinatorMode::ClusterBomb)).await, ["a=x&b=7 a n0", "a=x&b=8 a n1", "a=y&b=7 a n0", "a=y&b=8 a n1", "a=z&b=7 a n0", "a=z&b=8 a n1"]);
    for mode in [CombinatorMode::Sniper, CombinatorMode::BatteringRam, CombinatorMode::Pitchfork, CombinatorMode::ClusterBomb] {
        assert!(expand(&one(&["a", "b"], &["none", "w"], mode)).await.is_empty(), "{mode:?}");
        assert!(expand(&one(&["a"], &[], mode)).await.is_empty(), "{mode:?}");
        assert!(expand(&one(&[], &["w"], mode)).await.is_empty(), "{mode:?}");
    }
    // A set that no parameter uses changes nothing.
    assert_eq!(expand(&one(&["a"], &["n", "none"], CombinatorMode::Pitchfork)).await, ["a=7&b=2 a n0", "a=8&b=2 a n1"]);
}

#[tokio::test]
async fn normal_requests_come_first_and_then_every_n() {
    let baseline = BaselinePolicy { initial_samples: 2, every_n_requests: Some(2) };
    let targets = vec![target("/?a=1", &["a"], &["w"], CombinatorMode::Sniper), target("/?b=1", &["b"], &["w"], CombinatorMode::Sniper)];
    let of = |p: &str| ["=1 *", "=1 *", "=v &0", "=w &1", "=1 *", "=x &2", "=y &3", "=1 *", "=z &4"].map(|s| format!("{p}{}", s.replace('&', &format!("{p} w"))));
    assert_eq!(expand(&job(vec![("w", words(&["v", "w", "x", "y", "z"]))], targets, Some(baseline))).await, [of("a"), of("b")].concat());
}

#[tokio::test]
async fn ranges_have_a_step_and_can_be_empty() {
    let spec = |s| job(vec![("n", s)], vec![target("/?a=1", &["a"], &["n"], CombinatorMode::Sniper)], None);
    assert_eq!(expand(&spec(range(-3, 4, 3))).await, ["a=-3 a n0", "a=0 a n1", "a=3 a n2"]);
    assert_eq!(expand(&spec(range(1, 2, 0))).await, ["a=1 a n0", "a=2 a n1"]);
    assert_eq!(expand(&spec(range(5, 5, 9))).await, ["a=5 a n0"]);
    assert!(expand(&spec(range(5, 4, 1))).await.is_empty());
}

async fn refusal(spec: &ScanJobSpec, limit: u64) -> String {
    let engine = HttpEngineBuilder::new().with_max_job_requests(limit).build().unwrap();
    let started = engine.start_job(spec.clone(), Arc::new(MemorySink::new())).await.err().expect("refused").to_string();
    // The same, except that building all of them at once has a lower limit.
    let expected = started.replace(&format!("at most {limit} "), &format!("at most {} ", limit.min(100_000)));
    assert_eq!(engine.expand_job(spec).await.unwrap_err().to_string(), expected);
    started
}

#[tokio::test]
async fn a_job_with_too_many_requests_is_refused_at_once() {
    let started = Instant::now();
    let all = range(i64::MIN, i64::MAX, 1);
    let bomb = |n: usize| {
        let names = ["a", "b", "c", "d"];
        job(vec![("n", range(1, 100_000, 1)), ("all", all.clone())], vec![target("/?a=1&b=1&c=1&d=1", &names[..n], &["n"; 4], CombinatorMode::ClusterBomb)], None)
    };
    assert!(refusal(&bomb(2), 10_000_000).await.contains("10000000000 requests, and at most 10000000"));
    // 10^20 is more than fits into 64 bits.
    assert!(refusal(&bomb(4), u64::MAX).await.contains("more requests than can be counted"));
    let every = job(vec![("all", all)], vec![target("/?a=1", &["a"], &["all"], CombinatorMode::Sniper)], None);
    assert!(refusal(&every, 10).await.contains("at most 10"));
    // Normal requests count as well.
    let baseline = BaselinePolicy { initial_samples: 1, every_n_requests: Some(2) };
    let few = job(vec![("w", words(&["x", "y", "z"]))], vec![target("/?a=1", &["a"], &["w"], CombinatorMode::Sniper)], Some(baseline));
    assert!(refusal(&few, 4).await.contains("5 requests"));
    assert_eq!(expand(&few).await.len(), 5);
    assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
}

#[tokio::test]
async fn a_range_can_end_at_the_highest_number() {
    let spec = job(vec![("n", range(i64::MAX - 1, i64::MAX, 1))], vec![target("/?a=1", &["a"], &["n"], CombinatorMode::Sniper)], None);
    assert_eq!(expand(&spec).await, [format!("a={} a n0", i64::MAX - 1), format!("a={} a n1", i64::MAX)]);
}

#[tokio::test]
async fn the_total_is_known_from_the_start() {
    let engine = HttpEngineBuilder::new().build().unwrap();
    let baseline = BaselinePolicy { initial_samples: 3, every_n_requests: Some(1000) };
    let spec = job(vec![("n", range(1, 50_000, 1))], vec![target("/?a=1", &["a"], &["n"], CombinatorMode::Sniper)], Some(baseline));
    let handle = engine.start_job(spec, Arc::new(MemorySink::new())).await.unwrap();
    assert_eq!(handle.status().await.total, Some(50_000 + 3 + 49));
    handle.cancel().await.unwrap();
    assert!(handle.ended().await.state.has_ended() && handle.is_done());
}

#[tokio::test]
async fn a_payload_can_be_recognized_in_another_job() {
    let engine = HttpEngineBuilder::new().build().unwrap();
    let mut hashes = Vec::new();
    for list in [["x", "y"], ["z", "x"]] {
        let sink = Arc::new(SqliteSink::open_in_memory().unwrap());
        let spec = job(vec![("w", words(&list))], vec![target("/?a=1", &["a"], &["w"], CombinatorMode::Sniper)], None);
        engine.start_job(spec, sink.clone()).await.unwrap().ended().await;
        let rows = sink.query_summaries(&Default::default()).unwrap();
        hashes.push([0, 1].map(|i| rows.iter().find(|r| r.payload_index == Some(i)).unwrap().payload_hash.clone().unwrap()));
    }
    assert_eq!(hashes[0][0], hashes[1][1]);
    assert_ne!(hashes[0][1], hashes[1][0]);
}

#[tokio::test]
async fn only_so_many_requests_are_built_without_sending_them() {
    let engine = HttpEngineBuilder::new().build().unwrap();
    let spec = |n| job(vec![("n", range(1, n, 1))], vec![target("/?a=1", &["a"], &["n"], CombinatorMode::Sniper)], None);
    assert_eq!(engine.expand_job(&spec(100_000)).await.unwrap().requests.len(), 100_000);
    assert!(engine.expand_job(&spec(100_001)).await.unwrap_err().to_string().contains("at most 100000"));
}
