//! Performance, concurrent H2/H3 multiplexing, batched SQLite, dynamic concurrency resizing,
//! and closed-loop `AutoTunePolicy` tests.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use engine_client::{
    AutoTuneController, HttpEngine, HttpEngineBuilder, MemorySink, SqliteSink,
};
use engine_core::{
    AutoTunePolicy, EngineEvent, HpackEncodingPolicy, HpackField, JobState, Protocol,
    ProtocolPreference, RatePolicy, RequestPlan, SafetyPolicy, ScanJobSpec, Target, TlsProfile,
    WireRequest, WorkloadSpec, SCAN_IR_VERSION,
};
use engine_h2::{
    encode_settings, encode_settings_ack, encode_wire_frame, flags, frame_type,
    try_decode_wire_frame, HpackEncoder, CLIENT_PREFACE,
};
use engine_h3::{
    decode_qpack_fields, encode_h3_frame, encode_h3_settings, encode_qpack_fields, encode_varint,
    frame_type as h3_frame_type, read_h3_frame_async, stream_type,
};
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::PrivateKeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn spawn_fast_h2c_server() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let conns = Arc::new(AtomicUsize::new(0));
    let conns_srv = conns.clone();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            conns_srv.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut preface = [0u8; 24];
                if sock.read_exact(&mut preface).await.is_err() || &preface != CLIENT_PREFACE {
                    return;
                }
                // Send server SETTINGS (max concurrent streams = 256).
                let mut init = BytesMut::new();
                encode_settings(&[(0x3, 256), (0x4, 1_048_576)], &mut init);
                if sock.write_all(&init).await.is_err() {
                    return;
                }
                let _ = sock.flush().await;

                let mut buf = BytesMut::with_capacity(65536);
                let mut enc = HpackEncoder::default();
                let mut tmp = [0u8; 16384];
                while let Ok(n) = sock.read(&mut tmp).await {
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);

                    let mut out = BytesMut::new();
                    while let Some(frame) = try_decode_wire_frame(&mut buf) {
                        match frame.header.frame_type {
                            frame_type::SETTINGS if (frame.header.flags & flags::ACK) == 0 => {
                                encode_settings_ack(&mut out);
                            }
                            frame_type::HEADERS => {
                                let sid = frame.header.stream_id;
                                if (frame.header.flags & flags::END_STREAM) != 0 {
                                    let fields = vec![
                                        HpackField {
                                            name: Bytes::from_static(b":status"),
                                            value: Bytes::from_static(b"200"),
                                            never_index: false,
                                        },
                                        HpackField {
                                            name: Bytes::from_static(b"content-type"),
                                            value: Bytes::from_static(b"text/plain"),
                                            never_index: false,
                                        },
                                    ];
                                    let mut hblk = BytesMut::new();
                                    enc.encode(&fields, HpackEncodingPolicy::Standard, &mut hblk);
                                    encode_wire_frame(
                                        frame_type::HEADERS,
                                        flags::END_HEADERS,
                                        sid,
                                        &hblk,
                                        &mut out,
                                    );
                                    encode_wire_frame(
                                        frame_type::DATA,
                                        flags::END_STREAM,
                                        sid,
                                        b"ok",
                                        &mut out,
                                    );
                                }
                            }
                            _ => {}
                        }
                    }
                    if !out.is_empty() {
                        if sock.write_all(&out).await.is_err() {
                            break;
                        }
                        let _ = sock.flush().await;
                    }
                }
            });
        }
    });

    (addr, conns)
}

async fn spawn_fast_h3_server() -> (SocketAddr, Vec<u8>, Arc<AtomicUsize>) {
    let cert = rcgen::generate_simple_self_signed(vec!["mux.h3.test".into()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let cert_pem = cert.cert.pem().into_bytes();
    let key_der = PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    tls_cfg.alpn_protocols = vec![b"h3".to_vec()];

    let quic_crypto = QuicServerConfig::try_from(tls_cfg).unwrap();
    let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let endpoint = quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();
    let conns = Arc::new(AtomicUsize::new(0));
    let conns_srv = conns.clone();

    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let cs = conns_srv.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                cs.fetch_add(1, Ordering::SeqCst);
                let _ctrl = if let Ok(mut ctrl) = conn.open_uni().await {
                    let mut init = BytesMut::new();
                    encode_varint(stream_type::CONTROL, &mut init).unwrap();
                    let s = encode_h3_settings(&[(0x06, 262144)], false).unwrap();
                    init.extend_from_slice(&s);
                    let _ = ctrl.write_all(&init).await;
                    Some(ctrl)
                } else {
                    None
                };

                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    tokio::spawn(async move {
                        while let Ok(Some(f)) = read_h3_frame_async(&mut recv, 1024 * 1024).await {
                            if f.frame_type == h3_frame_type::HEADERS {
                                let _ = decode_qpack_fields(&f.payload);
                            }
                        }
                        let fields = vec![HpackField {
                            name: Bytes::from_static(b":status"),
                            value: Bytes::from_static(b"200"),
                            never_index: false,
                        }];
                        let mut qhdr = BytesMut::new();
                        encode_qpack_fields(&fields, HpackEncodingPolicy::Standard, &mut qhdr);
                        let mut wire = BytesMut::new();
                        encode_h3_frame(h3_frame_type::HEADERS, &qhdr, &mut wire).unwrap();
                        encode_h3_frame(h3_frame_type::DATA, b"h3ok", &mut wire).unwrap();
                        let _ = send.write_all(&wire).await;
                        let _ = send.finish();
                    });
                }
            });
        }
    });

    (addr, cert_pem, conns)
}

/// 1. 40 simultaneous cold HTTP/2 requests and 40 simultaneous cold HTTP/3 requests coalesce
///    each onto ONE single multiplexed connection (not 40 separate handshakes!).
#[tokio::test]
async fn h2_and_h3_concurrent_pool_multiplexing_and_dial_coalescing() {
    let (h2_addr, h2_conns) = spawn_fast_h2c_server().await;
    let (h3_addr, h3_cert, h3_conns) = spawn_fast_h3_server().await;

    let engine = HttpEngineBuilder::new()
        .with_max_streams_per_h2_conn(100)
        .with_max_streams_per_h3_conn(100)
        .build()
        .unwrap();

    // 40 concurrent cold H2 requests
    let h2_target = Target::http("127.0.0.1", h2_addr.port())
        .with_protocol(ProtocolPreference::Http2PriorKnowledge);
    let mut h2_tasks = Vec::with_capacity(40);
    for i in 0..40 {
        let eng = engine.clone();
        let t = h2_target.clone();
        h2_tasks.push(tokio::spawn(async move {
            eng.send(RequestPlan::new(t, WireRequest::get(format!("/item/{i}"))))
                .await
                .unwrap()
        }));
    }
    let mut h2_streams = std::collections::HashSet::new();
    for task in h2_tasks {
        let rec = task.await.unwrap();
        assert_eq!(rec.metrics.protocol, Protocol::Http2);
        assert_eq!(rec.response.as_ref().unwrap().status_code, Some(200));
        h2_streams.insert(rec.connection.stream_id.unwrap());
    }
    assert_eq!(h2_streams.len(), 40);
    assert_eq!(
        h2_conns.load(Ordering::SeqCst),
        1,
        "expected all 40 concurrent H2 requests to multiplex over 1 connection"
    );

    // 40 concurrent cold H3 requests
    let h3_target = Target::https("mux.h3.test", h3_addr.port())
        .with_resolve_override(h3_addr)
        .with_protocol(ProtocolPreference::Http3Only);
    let mut tls = TlsProfile::default();
    tls.extra_root_certs_pem.push(h3_cert);
    tls.alpn_protocols = Some(vec![b"h3".to_vec()]);

    let mut h3_tasks = Vec::with_capacity(40);
    for i in 0..40 {
        let eng = engine.clone();
        let t = h3_target.clone();
        let tls_c = tls.clone();
        h3_tasks.push(tokio::spawn(async move {
            let mut plan = RequestPlan::new(t, WireRequest::get(format!("/h3/{i}")));
            plan.options.tls_profile = Some(tls_c);
            eng.send(plan).await.unwrap()
        }));
    }
    let mut h3_streams = std::collections::HashSet::new();
    for task in h3_tasks {
        let rec = task.await.unwrap();
        assert_eq!(rec.metrics.protocol, Protocol::Http3);
        assert_eq!(rec.response.as_ref().unwrap().status_code, Some(200));
        h3_streams.insert(rec.connection.stream_id.unwrap());
    }
    assert_eq!(h3_streams.len(), 40);
    assert_eq!(
        h3_conns.load(Ordering::SeqCst),
        1,
        "expected all 40 concurrent H3 requests to multiplex over 1 QUIC connection"
    );
}

/// 2. Live `JobHandle::update_rate` dynamically resizes in-flight concurrency mid-job.
#[tokio::test]
async fn dynamic_concurrency_live_update_mid_job() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let cur = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let cur_srv = cur.clone();
    let peak_srv = peak.clone();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let c = cur_srv.clone();
            let p = peak_srv.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let now_in = c.fetch_add(1, Ordering::SeqCst) + 1;
                    p.fetch_max(now_in, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    c.fetch_sub(1, Ordering::SeqCst);
                    if sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok")
                        .await
                        .is_err()
                    {
                        break;
                    }
                    let _ = sock.flush().await;
                }
            });
        }
    });

    let engine = HttpEngineBuilder::new().build().unwrap();
    let target = Target::http("127.0.0.1", addr.port());
    let items: Vec<RequestPlan> = (0..30)
        .map(|i| RequestPlan::new(target.clone(), WireRequest::get(format!("/r/{i}"))))
        .collect();

    let spec = ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "dynamic-conc".into(),
        metadata: BTreeMap::new(),
        session_slots: Vec::new(),
        payload_sets: BTreeMap::new(),
        workload: WorkloadSpec::Requests { items },
        execution: Default::default(),
        rate: RatePolicy::default().with_max_concurrency(1),
        safety: SafetyPolicy::disabled(),
        triggers: Vec::new(),
        retention: Default::default(),
    };

    let sink = Arc::new(MemorySink::new());
    let handle = engine.start_job(spec, sink.clone()).await.unwrap();

    // Let 2 requests run sequentially at concurrency=1, then hot-scale to 10!
    tokio::time::sleep(Duration::from_millis(60)).await;
    handle
        .update_rate(RatePolicy::default().with_max_concurrency(10))
        .await
        .unwrap();

    let summary = handle.wait().await.unwrap();
    assert_eq!(summary.final_state, JobState::Completed);
    assert_eq!(summary.completed, 30);
    assert!(
        peak.load(Ordering::SeqCst) >= 5,
        "expected peak in-flight concurrency to jump after live update_rate, got {}",
        peak.load(Ordering::SeqCst)
    );
}

/// 3. Closed-loop `AutoTunePolicy`: ramps up from `initial_concurrency = 2`, detects server
///    429 ceiling (`in_flight > 8`), backs off cleanly, and emits `EngineEvent::AutoTuneAdjusted`.
#[tokio::test]
async fn autotune_ramps_up_backs_off_on_429_and_emits_events() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let in_flight = Arc::new(AtomicUsize::new(0));
    let if_srv = in_flight.clone();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let inf = if_srv.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 2048];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let current = inf.fetch_add(1, Ordering::SeqCst) + 1;
                    tokio::time::sleep(Duration::from_millis(6)).await;
                    let resp = if current > 8 {
                        "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\nslow"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok"
                    };
                    inf.fetch_sub(1, Ordering::SeqCst);
                    if sock.write_all(resp.as_bytes()).await.is_err() {
                        break;
                    }
                    let _ = sock.flush().await;
                }
            });
        }
    });

    let engine = HttpEngineBuilder::new().build().unwrap();
    let target = Target::http("127.0.0.1", addr.port());
    let items: Vec<RequestPlan> = (0..140)
        .map(|i| RequestPlan::new(target.clone(), WireRequest::get(format!("/at/{i}"))))
        .collect();

    let at_policy = AutoTunePolicy {
        enabled: true,
        initial_concurrency: 2,
        min_concurrency: 1,
        max_concurrency: 24,
        max_rps: None,
        calibration_samples: 4,
        latency_knee_multiplier: 3.0,
        latency_knee_min_ms: 50,
        slow_start_multiplier: 1.8,
        additive_step: 2,
        latency_backoff_factor: 0.85,
        error_backoff_factor: 0.5,
        probe_interval_ms: 50,
        cooldown_after_limit_ms: 150,
    };

    let spec = ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "autotune-429-test".into(),
        metadata: BTreeMap::new(),
        session_slots: Vec::new(),
        payload_sets: BTreeMap::new(),
        workload: WorkloadSpec::Requests { items },
        execution: Default::default(),
        rate: RatePolicy::default().with_auto_tune(at_policy),
        safety: SafetyPolicy::disabled(),
        triggers: Vec::new(),
        retention: Default::default(),
    };

    let sink = Arc::new(MemorySink::new());
    let handle = engine.start_job(spec, sink.clone()).await.unwrap();
    let summary = handle.wait().await.unwrap();
    assert_eq!(summary.final_state, JobState::Completed);
    assert_eq!(summary.completed, 140);

    let events = sink.events_snapshot();
    let adjustments: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            EngineEvent::AutoTuneAdjusted {
                old_concurrency,
                new_concurrency,
                reason,
                ..
            } => Some((*old_concurrency, *new_concurrency, reason.clone())),
            _ => None,
        })
        .collect();

    assert!(
        adjustments.iter().any(|(o, n, _)| n > o),
        "expected AutoTune to ramp concurrency upward, got {adjustments:?}"
    );
    assert!(
        adjustments
            .iter()
            .any(|(o, n, r)| n < o && r.contains("429")),
        "expected AutoTune to back off on 429 ceiling, got {adjustments:?}"
    );
}

/// 4. Unit verification of proactive latency-knee backoff before any 429/5xx occurs.
#[test]
fn autotune_controller_proactive_latency_knee_backoff() {
    let mut ctrl = AutoTuneController::new(AutoTunePolicy {
        enabled: true,
        initial_concurrency: 10,
        min_concurrency: 2,
        max_concurrency: 32,
        calibration_samples: 4,
        latency_knee_multiplier: 1.75,
        latency_knee_min_ms: 20,
        latency_backoff_factor: 0.8,
        probe_interval_ms: 50,
        ..Default::default()
    });

    // Calibrate clean 10ms baseline.
    for _ in 0..5 {
        let _ = ctrl.observe(Some(Duration::from_millis(10)), Some(200), false, None, false);
    }

    // Wait past probe_interval_ms and feed queueing delay (50ms -> 5x baseline, +40ms delta).
    std::thread::sleep(Duration::from_millis(60));
    let mut backoff = None;
    for _ in 0..6 {
        if let Some(adj) =
            ctrl.observe(Some(Duration::from_millis(50)), Some(200), false, None, false)
        {
            backoff = Some(adj);
            break;
        }
    }
    let adj = backoff.expect("expected proactive latency-knee backoff");
    assert!(adj.reason.contains("latency_knee_backoff"));
    assert_eq!(adj.old_concurrency, 10);
    assert_eq!(adj.new_concurrency, 8);
}

/// 5. High-throughput benchmark: 1,000 multiplexed HTTP/2 exchanges persisted through the
///    dedicated batched `SqliteSink` writer thread with strict read-your-own-writes verification.
#[tokio::test]
async fn batched_sqlite_and_h2_multiplex_1000_exchange_benchmark() {
    let (h2_addr, h2_conns) = spawn_fast_h2c_server().await;
    let engine = HttpEngineBuilder::new()
        .with_max_streams_per_h2_conn(128)
        .build()
        .unwrap();

    let target = Target::http("127.0.0.1", h2_addr.port())
        .with_protocol(ProtocolPreference::Http2PriorKnowledge);
    let items: Vec<RequestPlan> = (0..1_000)
        .map(|i| RequestPlan::new(target.clone(), WireRequest::get(format!("/bench/{i}"))))
        .collect();

    let tmp_db = std::env::temp_dir().join(format!(
        "http_engine_bench_{}.sqlite",
        chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
    ));
    let sqlite = Arc::new(SqliteSink::open(&tmp_db).unwrap());

    let spec = ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "h2-sqlite-1000-bench".into(),
        metadata: BTreeMap::new(),
        session_slots: Vec::new(),
        payload_sets: BTreeMap::new(),
        workload: WorkloadSpec::Requests { items },
        execution: Default::default(),
        rate: RatePolicy::default().with_max_concurrency(64),
        safety: SafetyPolicy::disabled(),
        triggers: Vec::new(),
        retention: Default::default(),
    };

    let start = Instant::now();
    let handle = engine.start_job(spec, sqlite.clone()).await.unwrap();
    let summary = handle.wait().await.unwrap();
    let elapsed = start.elapsed();

    assert_eq!(summary.final_state, JobState::Completed);
    assert_eq!(summary.completed, 1_000);
    assert_eq!(summary.failed, 0);
    assert_eq!(h2_conns.load(Ordering::SeqCst), 1);

    let persisted = sqlite.count_for_job(&summary.job_id.prefixed()).unwrap();
    assert_eq!(persisted, 1_000);

    let rps = 1_000.0 / elapsed.as_secs_f64();
    println!(
        "[BENCH] 1000 H2-multiplexed + batched SQLite exchanges in {:?} ({:.0} req/s, 1 H2 conn)",
        elapsed, rps
    );

    let _ = std::fs::remove_file(&tmp_db);
    let _ = std::fs::remove_file(tmp_db.with_extension("sqlite-wal"));
    let _ = std::fs::remove_file(tmp_db.with_extension("sqlite-shm"));
}
