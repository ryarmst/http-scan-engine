//! A cancelled job keeps the records of what it sent, servers that speak only HTTP/1.1 are dialed at the same time,
//! and a pattern is compiled once.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use engine_client::{HttpEngine, HttpEngineBuilder, MemorySink};
use engine_core::{
    compiled_regex, JobState, ProtocolPreference, RatePolicy, RequestPlan, SafetyPolicy, ScanJobSpec, Target,
    WireRequest, WorkloadSpec, SCAN_IR_VERSION,
};
use engine_transport::tls_profile_with_root_pem;
use rustls::pki_types::PrivateKeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_job_records_the_requests_that_it_had_sent() {
    // Answers later the more requests it has seen, so that the answers don't come together.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(AtomicU64::new(0));
    let counter = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let counter = counter.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                if sock.read(&mut buf).await.unwrap_or(0) == 0 {
                    return;
                }
                let n = counter.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(300 + 40 * n)).await;
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
            });
        }
    });

    let target = Target::http("127.0.0.1", port);
    let items = (0..20).map(|i| RequestPlan::new(target.clone(), WireRequest::get(format!("/{i}")))).collect();
    let spec = ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "cancelled".into(),
        metadata: BTreeMap::new(),
        session_slots: Vec::new(),
        payload_sets: BTreeMap::new(),
        workload: WorkloadSpec::Requests { items },
        execution: Default::default(),
        rate: RatePolicy::default().with_max_concurrency(10),
        safety: SafetyPolicy::disabled(),
        triggers: Vec::new(),
        retention: Default::default(),
    };
    let engine = HttpEngineBuilder::new().build().unwrap();
    let sink = Arc::new(MemorySink::new());
    let handle = engine.start_job(spec, sink.clone()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(150)).await;
    handle.cancel().await.unwrap();
    // A client that polls the state reads the results as soon as the job has ended, so it must not say so earlier.
    let waiting = handle.status().await;
    assert_eq!(waiting.state, JobState::Running);
    assert_eq!(waiting.pause_reason.map(|r| r.source), Some("operator".into()));
    let snap = loop {
        let snap = handle.status().await;
        if snap.state.has_ended() {
            break snap;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    };

    assert_eq!(snap.state, JobState::Cancelled);
    assert_eq!(snap.pause_reason.map(|r| r.detail), Some("cancelled by caller".into()));
    assert_eq!(seen.load(Ordering::SeqCst), 10, "nothing more is sent after the cancel");
    assert_eq!(sink.records_snapshot().len(), 10, "each request that the server saw has a record");
    assert_eq!(snap.completed, 10);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cancelled_job_does_not_wait_for_turns_that_it_will_not_use() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(AtomicU64::new(0));
    let counter = seen.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf).await;
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        }
    });
    let target = Target::http("127.0.0.1", port);
    let items = (0..8).map(|i| RequestPlan::new(target.clone(), WireRequest::get(format!("/{i}")))).collect();
    let mut rate = RatePolicy::default().with_max_concurrency(8);
    // One request in five seconds, so seven of them wait for their turn.
    rate.requests_per_second = Some(0.2);
    let spec = ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "paced".into(),
        metadata: BTreeMap::new(),
        session_slots: Vec::new(),
        payload_sets: BTreeMap::new(),
        workload: WorkloadSpec::Requests { items },
        execution: Default::default(),
        rate,
        safety: SafetyPolicy::disabled(),
        triggers: Vec::new(),
        retention: Default::default(),
    };
    let engine = HttpEngineBuilder::new().build().unwrap();
    let sink = Arc::new(MemorySink::new());
    let handle = engine.start_job(spec, sink.clone()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    handle.cancel().await.unwrap();
    let snap = tokio::time::timeout(Duration::from_secs(2), handle.ended()).await.expect("the job ends at once");
    assert_eq!(snap.state, JobState::Cancelled);
    assert_eq!((seen.load(Ordering::SeqCst), sink.records_snapshot().len()), (1, 1));
}

/// A TLS server that speaks only HTTP/1.1, closes after each answer, and takes 100 ms over a handshake.
async fn slow_handshake_server() -> (u16, Vec<u8>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let cert_pem = cert.cert.pem().into_bytes();
    let key_der = PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                let Ok(mut tls) = acceptor.accept(sock).await else { return };
                let mut buf = [0u8; 4096];
                if tls.read(&mut buf).await.unwrap_or(0) == 0 {
                    return;
                }
                let _ = tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
                let _ = tls.shutdown().await;
            });
        }
    });
    (port, cert_pem)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_https_server_without_http2_is_dialed_by_many_requests_at_once() {
    let (port, pem) = slow_handshake_server().await;
    let engine = HttpEngineBuilder::new().build().unwrap();
    let mut target = Target::https("localhost", port);
    target.resolve_override = Some(([127, 0, 0, 1], port).into());
    assert_eq!(target.protocol, ProtocolPreference::Auto);

    let burst = |n: usize| {
        let (engine, target, pem) = (engine.clone(), target.clone(), pem.clone());
        async move {
            let started = Instant::now();
            let mut sends = tokio::task::JoinSet::new();
            for i in 0..n {
                let engine = engine.clone();
                let mut plan = RequestPlan::new(target.clone(), WireRequest::get(format!("/{i}")));
                plan.options.tls_profile = Some(tls_profile_with_root_pem(pem.clone()));
                sends.spawn(async move { engine.send(plan).await.unwrap().metrics.status_code });
            }
            while let Some(status) = sends.join_next().await {
                assert_eq!(status.unwrap(), Some(200));
            }
            started.elapsed()
        }
    };
    // One after the other, ten handshakes take a second. The first burst waits for one dial to learn what the
    // server speaks, and the second knows it.
    let cold = burst(10).await;
    assert!(cold < Duration::from_millis(600), "the first ten took {cold:?}");
    let warm = burst(10).await;
    assert!(warm < Duration::from_millis(400), "the next ten took {warm:?}");
}

#[test]
fn a_pattern_is_compiled_once() {
    let pattern = r"(?i)(sql syntax|ORA-\d{5}|unclosed quotation|SQLSTATE\[\w+\])";
    assert!(compiled_regex(pattern).unwrap().is_match("ORA-00933"));
    let started = Instant::now();
    for _ in 0..20_000 {
        assert!(compiled_regex(pattern).unwrap().is_match("ORA-00933"));
    }
    // Compiling it each time takes several seconds.
    assert!(started.elapsed() < Duration::from_secs(1), "took {:?}", started.elapsed());
    assert!(compiled_regex("(").is_err());
}
