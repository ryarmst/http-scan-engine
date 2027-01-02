//! A request that changes data is never sent twice, and a repeated one is marked.

use std::future::Future;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use engine_client::{ExchangeQueryFilter, ExchangeSink, HttpEngine, HttpEngineBuilder, MemorySink, SqliteSink};
use engine_core::{
    HpackEncodingPolicy, HpackField, JobState, ProtocolPreference, RatePolicy, RedirectPolicy,
    RequestPlan, SafetyClass, SafetyPolicy, ScanJobSpec, Target, TlsProfile, WireRequest, WorkloadSpec, SCAN_IR_VERSION,
};
use engine_h2::{
    encode_settings, encode_wire_frame, extract_headers_fragment, flags, frame_type,
    try_decode_wire_frame, HpackDecoder, HpackEncoder, CLIENT_PREFACE,
};
use engine_transport::tls_profile_with_root_pem;
use rustls::pki_types::PrivateKeyDer;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::server::TlsStream;

type Log = Arc<Mutex<Vec<String>>>;

/// Answers with `200`, except for these paths:
/// `/drop` closes without an answer, `/once` does so the first time only, `/partial` closes after
/// an interim `100`, `/last` closes just after its answer, `/late` sends an unasked-for `408` then,
/// and `/moved` redirects to `/ok`.
async fn serve_h1<S: AsyncRead + AsyncWrite + Unpin>(mut sock: S, log: Log) {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    while let Ok(n) = sock.read(&mut buf).await {
        if n == 0 {
            return;
        }
        raw.extend_from_slice(&buf[..n]);
        if !raw.windows(4).any(|w| w == b"\r\n\r\n") {
            continue;
        }
        let text = String::from_utf8_lossy(&raw).to_string();
        raw.clear();
        let line = text.split(" HTTP").next().unwrap().to_string();
        let seen = {
            let mut log = log.lock().unwrap();
            log.push(line.clone());
            log.iter().filter(|l| **l == line).count()
        };
        if line.contains("/drop") || (line.contains("/once") && seen == 1) {
            return;
        }
        if line.contains("/partial") {
            let _ = sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
            return;
        }
        let _ = match line.contains("/moved") {
            true => sock.write_all(b"HTTP/1.1 302 Found\r\nLocation: /ok\r\nContent-Length: 0\r\n\r\n"),
            false => sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"),
        }
        .await;
        let _ = sock.flush().await;
        if line.contains("/last") {
            let _ = sock.shutdown().await;
            return;
        }
        if line.contains("/late") {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let _ = sock
                .write_all(b"HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\n\r\n")
                .await;
            let _ = sock.flush().await;
        }
    }
}

async fn h1_target() -> (Target, Log) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Log::default();
    let l = log.clone();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            tokio::spawn(serve_h1(sock, l.clone()));
        }
    });
    (Target::http("127.0.0.1", port), log)
}

fn plan(target: &Target, method: &'static str, path: &'static str) -> RequestPlan {
    RequestPlan::new(target.clone(), WireRequest::method(method, path))
}

fn count(log: &Log, line: &str) -> usize {
    log.lock().unwrap().iter().filter(|l| *l == line).count()
}

#[tokio::test]
async fn a_request_that_changes_data_is_not_sent_twice() {
    for method in ["POST", "PUT", "PATCH", "DELETE", "get", "CUSTOM"] {
        for path in ["/drop", "/partial"] {
            let (target, log) = h1_target().await;
            let engine = HttpEngineBuilder::new().build().unwrap();
            engine.send(plan(&target, method, "/ok")).await.unwrap();
            assert!(engine.send(plan(&target, method, path)).await.is_err());
            assert_eq!(count(&log, &format!("{method} {path}")), 1, "{method} {path}");
        }
    }
}

#[tokio::test]
async fn a_get_that_may_change_data_is_not_sent_twice() {
    let (target, log) = h1_target().await;
    let engine = HttpEngineBuilder::new().build().unwrap();

    let mut changing = plan(&target, "GET", "/drop?1");
    changing.options.safety_class = SafetyClass::StateChanging;
    let mut with_body = plan(&target, "GET", "/drop?2");
    with_body.request = with_body.request.with_body("x=1");
    let mut raw = plan(&target, "GET", "/drop?3");
    raw.request = WireRequest::RawBytes {
        bytes: Bytes::from_static(b"GET /drop?3 HTTP/1.1\r\nHost: a\r\n\r\n"),
    };
    for (i, plan) in [changing, with_body, raw].into_iter().enumerate() {
        engine.send(self::plan(&target, "GET", "/ok")).await.unwrap();
        assert!(engine.send(plan).await.is_err());
        assert_eq!(count(&log, &format!("GET /drop?{}", i + 1)), 1);
    }

    // The server had begun to answer, so this was no idle connection.
    engine.send(plan(&target, "GET", "/ok")).await.unwrap();
    assert!(engine.send(plan(&target, "GET", "/partial")).await.is_err());
    assert_eq!(count(&log, "GET /partial"), 1);
}

#[tokio::test]
async fn a_safe_request_is_sent_again_and_marked() {
    let (target, log) = h1_target().await;
    let engine = HttpEngineBuilder::new().build().unwrap();
    for method in ["GET", "HEAD", "OPTIONS"] {
        assert!(!engine.send(plan(&target, "GET", "/ok")).await.unwrap().resent);
        let rec = engine.send(plan(&target, method, "/once")).await;
        // The test server sends a body to HEAD too, which doesn't matter here.
        assert!(rec.unwrap().resent);
        assert_eq!(count(&log, &format!("{method} /once")), 2);
    }
}

#[tokio::test]
async fn a_repeated_redirect_does_not_affect_the_next_request() {
    let (target, log) = h1_target().await;
    let engine = HttpEngineBuilder::new().build().unwrap();
    engine.send(plan(&target, "GET", "/ok")).await.unwrap();
    let mut moved = plan(&target, "GET", "/once/moved");
    moved.options.redirects = RedirectPolicy::Follow {
        max_hops: 1,
        preserve_auth_cross_origin: false,
    };
    let rec = engine.send(moved).await.unwrap();
    assert_eq!(rec.metrics.status_code, Some(200));
    assert!(rec.resent, "the first request was sent twice");
    assert!(rec.connection.reused, "the second one can use an open connection");
    assert_eq!((count(&log, "GET /once/moved"), count(&log, "GET /ok")), (2, 2));
}

#[tokio::test]
async fn stored_results_show_which_requests_were_sent_again() {
    let (target, log) = h1_target().await;
    let engine = HttpEngineBuilder::new().build().unwrap();
    let sink = Arc::new(SqliteSink::open_in_memory().unwrap());
    let spec = ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "resend".into(),
        metadata: Default::default(),
        session_slots: Vec::new(),
        payload_sets: Default::default(),
        workload: WorkloadSpec::Requests {
            items: [
                ("GET", "/ok"),
                ("GET", "/once"),
                ("GET", "/drop"),
                ("GET", "/ok"),
                ("POST", "/drop"),
            ]
            .map(|(m, p)| {
                let mut plan = plan(&target, m, p);
                plan.attribution.interaction_id = Some(format!("{m} {p}"));
                plan
            })
            .to_vec(),
        },
        execution: Default::default(),
        rate: RatePolicy::default().with_max_concurrency(1),
        safety: SafetyPolicy::disabled(),
        triggers: Vec::new(),
        retention: Default::default(),
    };
    let handle = engine.start_job(spec, sink.clone()).await.unwrap();
    assert_eq!(handle.wait().await.unwrap().final_state, JobState::Completed);

    let rows = sink.query_summaries(&ExchangeQueryFilter::default()).unwrap();
    let mut got = rows
        .iter()
        .map(|r| {
            let rec = sink.get_exchange(&r.exchange_id).unwrap().unwrap();
            assert_eq!(rec.resent, r.resent);
            let id = r.interaction_id.clone().unwrap();
            (id, r.status_code, r.error_kind.is_some(), r.resent)
        })
        .collect::<Vec<_>>();
    got.sort();
    assert_eq!(
        got,
        [
            ("GET /drop".to_string(), None, true, true),
            ("GET /ok".to_string(), Some(200), false, false),
            ("GET /ok".to_string(), Some(200), false, false),
            ("GET /once".to_string(), Some(200), false, true),
            ("POST /drop".to_string(), None, true, false),
        ]
    );
    assert_eq!(count(&log, "GET /drop"), 2);
    assert_eq!(count(&log, "POST /drop"), 1);
}

#[tokio::test]
async fn databases_without_the_resent_column_are_upgraded() {
    let dir = std::env::temp_dir().join(format!("resend-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("old.sqlite");
    drop(SqliteSink::open(&path).unwrap());
    let old = rusqlite::Connection::open(&path).unwrap();
    old.execute_batch("ALTER TABLE exchanges DROP COLUMN resent").unwrap();
    drop(old);

    let (target, _) = h1_target().await;
    let engine = HttpEngineBuilder::new().build().unwrap();
    engine.send(plan(&target, "GET", "/ok")).await.unwrap();
    let rec = engine.send(plan(&target, "GET", "/once")).await.unwrap();
    for rows in 1..=2 {
        let sink = SqliteSink::open(&path).unwrap();
        let mut rec = rec.clone();
        rec.exchange_id = engine_core::ExchangeId::new();
        sink.on_exchange(Arc::new(rec)).await.unwrap();
        let got = sink.query_summaries(&ExchangeQueryFilter::default()).unwrap();
        assert_eq!((got.len(), got.iter().all(|r| r.resent)), (rows, true));
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The server closed the connection, or sent something unasked, while it was idle.
async fn idle_connections_are_checked(target: Target, log: Log, tls: Option<TlsProfile>) {
    let engine = HttpEngineBuilder::new().build().unwrap();
    let plan = |method, path| {
        let mut plan = plan(&target, method, path);
        plan.options.tls_profile = tls.clone();
        plan
    };
    for path in ["/last", "/late"] {
        for _ in 0..5 {
            engine.send(plan("POST", path)).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            let rec = engine.send(plan("POST", "/ok")).await.unwrap();
            assert_eq!(rec.metrics.status_code, Some(200));
            assert!(!rec.connection.reused && !rec.resent);
            // A connection without problems is still reused.
            let rec = engine.send(plan("POST", "/ok")).await.unwrap();
            assert!(rec.connection.reused);
        }
    }
    assert_eq!(count(&log, "POST /ok"), 20);
}

#[tokio::test]
async fn closed_idle_connections_are_not_used() {
    let (target, log) = h1_target().await;
    idle_connections_are_checked(target, log, None).await;
}

/// Accepts TLS 1.3 connections and hands each to `serve`.
async fn tls_target<F, Fut>(serve: F) -> (Target, TlsProfile)
where
    F: Fn(TlsStream<TcpStream>) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let key = PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.cert.der().clone()], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            if let Ok(tls) = acceptor.accept(sock).await {
                tokio::spawn(serve(tls));
            }
        }
    });
    let mut target = Target::https("localhost", addr.port());
    target.resolve_override = Some(addr);
    target.protocol = ProtocolPreference::Http1Only;
    (target, tls_profile_with_root_pem(cert.cert.pem().into_bytes()))
}

#[tokio::test]
async fn closed_idle_tls_connections_are_not_used() {
    let log = Log::default();
    let l = log.clone();
    let (target, tls) = tls_target(move |sock| serve_h1(sock, l.clone())).await;
    idle_connections_are_checked(target, log, Some(tls)).await;
}

/// TLS 1.3 servers may send session tickets or new keys at any time.
#[tokio::test]
async fn tls_messages_without_data_do_not_end_reuse() {
    let (target, tls) = tls_target(|mut sock| async move {
        let mut buf = [0u8; 4096];
        while matches!(sock.read(&mut buf).await, Ok(n) if n > 0) {
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
            let _ = sock.flush().await;
            tokio::time::sleep(Duration::from_millis(20)).await;
            sock.get_mut().1.refresh_traffic_keys().unwrap();
            let _ = sock.flush().await;
        }
    })
    .await;
    let engine = HttpEngineBuilder::new().build().unwrap();
    for i in 0..5 {
        let mut plan = plan(&target, "POST", "/ok");
        plan.options.tls_profile = Some(tls.clone());
        let rec = engine.send(plan).await.unwrap();
        assert_eq!(rec.connection.reused, i > 0);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// An HTTP/2 server. `/drop` closes the connection, `/goaway` refuses the stream with a `GOAWAY`,
/// `/refuse` resets it with `REFUSED_STREAM`, and `/reset` resets it with `INTERNAL_ERROR`. The
/// last three do so the first time only.
async fn h2_target() -> (Target, Log) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Log::default();
    let l = log.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let log = l.clone();
            tokio::spawn(async move {
                let mut preface = vec![0u8; CLIENT_PREFACE.len()];
                sock.read_exact(&mut preface).await.unwrap();
                let mut out = BytesMut::new();
                encode_settings(&[], &mut out);
                sock.write_all(&out).await.unwrap();
                let (mut enc, mut dec) = (HpackEncoder::new(4096), HpackDecoder::new(4096));
                let mut buf = BytesMut::new();
                loop {
                    let Some(frame) = try_decode_wire_frame(&mut buf) else {
                        if !matches!(sock.read_buf(&mut buf).await, Ok(n) if n > 0) {
                            return;
                        }
                        continue;
                    };
                    if frame.header.frame_type != frame_type::HEADERS {
                        continue;
                    }
                    let sid = frame.header.stream_id;
                    let block = extract_headers_fragment(&frame).unwrap();
                    let fields = dec.decode(block).unwrap();
                    let get = |name: &[u8]| {
                        let f = fields.iter().find(|f| &f.name[..] == name).unwrap();
                        String::from_utf8_lossy(&f.value).to_string()
                    };
                    let line = format!("{} {}", get(b":method"), get(b":path"));
                    let first = {
                        let mut log = log.lock().unwrap();
                        let first = !log.contains(&line);
                        log.push(line.clone());
                        first
                    };
                    let mut out = BytesMut::new();
                    if line.contains("/drop") {
                        return;
                    } else if line.contains("/goaway") && first {
                        let mut p = BytesMut::new();
                        p.extend_from_slice(&(sid - 2).to_be_bytes());
                        p.extend_from_slice(&0u32.to_be_bytes());
                        encode_wire_frame(frame_type::GOAWAY, 0, 0, &p, &mut out);
                    } else if (line.contains("/refuse") || line.contains("/reset")) && first {
                        let code: u32 = if line.contains("/refuse") { 7 } else { 2 };
                        let p = code.to_be_bytes();
                        encode_wire_frame(frame_type::RST_STREAM, 0, sid, &p, &mut out);
                    } else {
                        let status = [HpackField {
                            name: Bytes::from_static(b":status"),
                            value: Bytes::from_static(b"200"),
                            never_index: false,
                        }];
                        let mut block = BytesMut::new();
                        enc.encode(&status, HpackEncodingPolicy::Standard, &mut block);
                        let fl = flags::END_HEADERS | flags::END_STREAM;
                        encode_wire_frame(frame_type::HEADERS, fl, sid, &block, &mut out);
                    }
                    sock.write_all(&out).await.unwrap();
                }
            });
        }
    });
    let mut target = Target::http("127.0.0.1", port);
    target.protocol = ProtocolPreference::Http2PriorKnowledge;
    (target, log)
}

#[tokio::test]
async fn http2_resends_only_what_the_server_did_not_process() {
    let (target, log) = h2_target().await;
    let engine = HttpEngineBuilder::new().build().unwrap();
    for (method, path, ok, resent, times) in [
        // Dropped after it may have been processed.
        ("POST", "/drop", false, false, 1),
        ("POST", "/reset", false, false, 1),
        ("GET", "/reset", true, true, 2),
        // RFC 9113, section 8.7: the server guarantees that it did not process these.
        ("POST", "/goaway", true, false, 2),
        ("POST", "/refuse", true, false, 2),
    ] {
        engine.send(plan(&target, "GET", "/ok")).await.unwrap();
        let rec = engine.send(plan(&target, method, path)).await;
        assert_eq!(rec.is_ok(), ok, "{method} {path}");
        assert_eq!(rec.is_ok_and(|r| r.resent), resent, "{method} {path}");
        assert_eq!(count(&log, &format!("{method} {path}")), times, "{method} {path}");
    }
}

#[tokio::test]
async fn a_request_that_an_http2_server_refused_counts_towards_the_limit() {
    for path in ["/refuse", "/goaway"] {
        for (most, state, sent) in [(None, JobState::Completed, 3), (Some(3), JobState::Completed, 3), (Some(2), JobState::Aborted, 2)] {
            let (target, log) = h2_target().await;
            let spec: ScanJobSpec = serde_json::from_value(serde_json::json!({
                "name": "refused",
                "workload": { "type": "requests", "items": [plan(&target, "GET", "/ok"), plan(&target, "GET", path)] },
                "execution": { "max_requests": most },
                "rate": { "max_concurrency": 1 },
            }))
            .unwrap();
            let handle = HttpEngineBuilder::new().build().unwrap().start_job(spec, Arc::new(MemorySink::new())).await.unwrap();
            let snap = tokio::time::timeout(Duration::from_secs(10), handle.ended()).await.unwrap();
            assert_eq!((snap.state, snap.sent, log.lock().unwrap().len() as u64), (state, sent, sent), "{path} {most:?}");
        }
    }
}

/// A server that crashes often resets the connection. It has the request by then, unlike after a refused connection.
#[tokio::test]
async fn a_reset_after_the_request_is_not_a_failure_to_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        sock.read_exact(&mut [0u8; 10]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        // Closing with unread data resets it.
    });
    let engine = HttpEngineBuilder::new().build().unwrap();
    let send = || engine.send(RequestPlan::new(Target::http("127.0.0.1", port), WireRequest::post("/").with_body(vec![b'x'; 5000])));
    let reset = send().await.unwrap_err();
    server.await.unwrap();
    assert_eq!(reset.kind(), "connection_closed", "{reset}");
    assert!(reset.to_string().contains("reset"), "{reset}");
    assert_eq!(send().await.unwrap_err().kind(), "transport");
}
