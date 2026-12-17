//! Milestone 5 integration tests:
//! 1. Local QUIC + HTTP/3 server: ALPN `h3`, QPACK, gzip body, trailers, `Http3Profile::chrome()`
//!    GREASE settings, and pooled QUIC connection reuse.
//! 2. `SyncStrategy::Http3Burst` staging 15 streams on one shared QUIC connection and releasing
//!    simultaneously with tight send spread.
//! 3. `H3PinnedConnection`: `WireRequest::RawFrames` (custom unknown H3 frame `0x21`) and
//!    RFC 9221 QUIC DATAGRAM echo via `write_raw` / `read_raw`.
//! 4. Composite `ClientFingerprintProfile` (`chrome` / `firefox` / `safari`) header ordering
//!    and `FixupPolicy::verbatim()` non-interference.
//! 5. Optional `#[ignore]` live internet HTTP/3 interoperability test (`https://cloudflare-quic.com/`).

use std::io::Write;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use engine_client::{HttpEngine, HttpEngineBuilder};
use engine_core::{
    ClientFingerprintProfile, ConnectOptions, FixupPolicy, HpackEncodingPolicy, HpackField,
    Http3Profile, Protocol, ProtocolPreference, RawFrame, RawFramePayload, RequestOptions,
    RequestPlan, SyncStrategy, Target, WireRequest,
};
use engine_h3::{
    decode_h3_settings, decode_qpack_fields, encode_h3_frame, encode_h3_settings,
    encode_qpack_fields, encode_varint, frame_type, read_h3_frame_async, read_varint_async,
    stream_type,
};
use flate2::write::GzEncoder;
use flate2::Compression;
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::PrivateKeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

struct LocalH3Server {
    addr: SocketAddr,
    cert_pem: Vec<u8>,
    client_settings: Arc<Mutex<Vec<(u64, u64)>>>,
    custom_frames_seen: Arc<Mutex<Vec<(u64, Bytes)>>>,
    connections_accepted: Arc<AtomicUsize>,
    requests_handled: Arc<AtomicUsize>,
}

async fn spawn_local_h3_server(hostname: &str) -> LocalH3Server {
    let cert = rcgen::generate_simple_self_signed(vec![hostname.to_string()]).unwrap();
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
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(65536));
    transport.datagram_send_buffer_size(65536);
    server_cfg.transport_config(Arc::new(transport));

    let endpoint = quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr = endpoint.local_addr().unwrap();

    let client_settings = Arc::new(Mutex::new(Vec::new()));
    let custom_frames_seen = Arc::new(Mutex::new(Vec::new()));
    let connections_accepted = Arc::new(AtomicUsize::new(0));
    let requests_handled = Arc::new(AtomicUsize::new(0));

    let cs_clone = client_settings.clone();
    let cf_clone = custom_frames_seen.clone();
    let ca_clone = connections_accepted.clone();
    let rh_clone = requests_handled.clone();

    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            let cs = cs_clone.clone();
            let cf = cf_clone.clone();
            let ca = ca_clone.clone();
            let rh = rh_clone.clone();
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else {
                    return;
                };
                ca.fetch_add(1, Ordering::SeqCst);

                // Open server HTTP/3 control stream and send server SETTINGS.
                let ctrl_stream = if let Ok(mut ctrl) = conn.open_uni().await {
                    let mut init = BytesMut::new();
                    encode_varint(stream_type::CONTROL, &mut init).unwrap();
                    let s = encode_h3_settings(&[(0x06, 262144), (0x33, 1)], false).unwrap();
                    init.extend_from_slice(&s);
                    let _ = ctrl.write_all(&init).await;
                    Some(ctrl)
                } else {
                    None
                };

                // Echo incoming QUIC DATAGRAMs.
                let dg_conn = conn.clone();
                tokio::spawn(async move {
                    while let Ok(dg) = dg_conn.read_datagram().await {
                        let mut reply = BytesMut::from(&b"echo:"[..]);
                        reply.extend_from_slice(&dg);
                        let _ = dg_conn.send_datagram(reply.freeze());
                    }
                });

                // Read client unidirectional control stream (SETTINGS).
                let uni_conn = conn.clone();
                let cs_uni = cs.clone();
                tokio::spawn(async move {
                    while let Ok(mut recv) = uni_conn.accept_uni().await {
                        let cs_inner = cs_uni.clone();
                        tokio::spawn(async move {
                            if let Ok(Some(stream_type::CONTROL)) = read_varint_async(&mut recv).await {
                                if let Ok(Some(frame)) =
                                    read_h3_frame_async(&mut recv, 1024 * 1024).await
                                {
                                    if frame.frame_type == frame_type::SETTINGS {
                                        if let Ok(entries) = decode_h3_settings(&frame.payload) {
                                            *cs_inner.lock().await = entries;
                                        }
                                    }
                                }
                            }
                        });
                    }
                });

                // Handle client bidirectional HTTP/3 request streams.
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let cf_bi = cf.clone();
                    let rh_bi = rh.clone();
                    tokio::spawn(async move {
                        let mut req_headers = Vec::new();
                        let mut req_body = BytesMut::new();
                        while let Ok(Some(frame)) =
                            read_h3_frame_async(&mut recv, 4 * 1024 * 1024).await
                        {
                            match frame.frame_type {
                                frame_type::HEADERS => {
                                    if let Ok(fields) = decode_qpack_fields(&frame.payload) {
                                        req_headers = fields;
                                    }
                                }
                                frame_type::DATA => {
                                    req_body.extend_from_slice(&frame.payload);
                                }
                                other => {
                                    cf_bi.lock().await.push((other, frame.payload));
                                }
                            }
                        }

                        let req_num = rh_bi.fetch_add(1, Ordering::SeqCst) + 1;
                        let path = req_headers
                            .iter()
                            .find(|(k, _)| k.as_ref() == b":path")
                            .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
                            .unwrap_or_else(|| "/".into());

                        let json_body = format!(
                            r#"{{"proto":"h3","path":"{path}","req_num":{req_num},"body_len":{}}}"#,
                            req_body.len()
                        );

                        let mut resp_wire = BytesMut::new();
                        if path == "/gzip" {
                            let mut gz = GzEncoder::new(Vec::new(), Compression::default());
                            gz.write_all(json_body.as_bytes()).unwrap();
                            let compressed = gz.finish().unwrap();

                            let hdr_fields = vec![
                                HpackField {
                                    name: Bytes::from_static(b":status"),
                                    value: Bytes::from_static(b"200"),
                                    never_index: false,
                                },
                                HpackField {
                                    name: Bytes::from_static(b"content-type"),
                                    value: Bytes::from_static(b"application/json"),
                                    never_index: false,
                                },
                                HpackField {
                                    name: Bytes::from_static(b"content-encoding"),
                                    value: Bytes::from_static(b"gzip"),
                                    never_index: false,
                                },
                            ];
                            let mut qhdr = BytesMut::new();
                            encode_qpack_fields(&hdr_fields, HpackEncodingPolicy::Standard, &mut qhdr);
                            encode_h3_frame(frame_type::HEADERS, &qhdr, &mut resp_wire).unwrap();
                            encode_h3_frame(frame_type::DATA, &compressed, &mut resp_wire).unwrap();

                            // Trailing HEADERS (trailers)
                            let trailers = vec![HpackField {
                                name: Bytes::from_static(b"x-trailer"),
                                value: Bytes::from_static(b"h3-verified"),
                                never_index: false,
                            }];
                            let mut qtr = BytesMut::new();
                            encode_qpack_fields(&trailers, HpackEncodingPolicy::Standard, &mut qtr);
                            encode_h3_frame(frame_type::HEADERS, &qtr, &mut resp_wire).unwrap();
                        } else {
                            let hdr_fields = vec![
                                HpackField {
                                    name: Bytes::from_static(b":status"),
                                    value: Bytes::from_static(b"200"),
                                    never_index: false,
                                },
                                HpackField {
                                    name: Bytes::from_static(b"content-type"),
                                    value: Bytes::from_static(b"application/json"),
                                    never_index: false,
                                },
                            ];
                            let mut qhdr = BytesMut::new();
                            encode_qpack_fields(&hdr_fields, HpackEncodingPolicy::Standard, &mut qhdr);
                            encode_h3_frame(frame_type::HEADERS, &qhdr, &mut resp_wire).unwrap();
                            encode_h3_frame(frame_type::DATA, json_body.as_bytes(), &mut resp_wire)
                                .unwrap();
                        }

                        let _ = send.write_all(&resp_wire).await;
                        let _ = send.finish();
                    });
                }

                drop(ctrl_stream);
            });
        }
    });

    LocalH3Server {
        addr,
        cert_pem,
        client_settings,
        custom_frames_seen,
        connections_accepted,
        requests_handled,
    }
}

/// 1. End-to-end HTTP/3 over QUIC: ALPN `h3`, QPACK, gzip decoding, trailers,
///    `Http3Profile::chrome()` GREASE settings, and pooled QUIC connection reuse.
#[tokio::test]
async fn h3_end_to_end_qpack_gzip_trailers_settings_and_pool_reuse() {
    let srv = spawn_local_h3_server("h3.local.test").await;
    let engine = HttpEngineBuilder::new().build().unwrap();

    let target = Target::https("h3.local.test", srv.addr.port())
        .with_resolve_override(srv.addr)
        .with_protocol(ProtocolPreference::Http3Only);

    let mut fp = ClientFingerprintProfile::chrome();
    fp.tls.extra_root_certs_pem.push(srv.cert_pem.clone());
    fp.tls.alpn_protocols = Some(vec![b"h3".to_vec()]);

    let opts = RequestOptions {
        protocol: Some(ProtocolPreference::Http3Only),
        client_fingerprint: Some(fp),
        ..Default::default()
    };

    // Request 1: gzip + trailers over cold QUIC connection.
    let mut plan1 = RequestPlan::new(target.clone(), WireRequest::get("/gzip"));
    plan1.options = opts.clone();
    let rec1 = engine.send(plan1).await.expect("H3 GET /gzip failed");
    let resp1 = rec1.response.as_ref().unwrap();

    assert_eq!(rec1.metrics.protocol, Protocol::Http3);
    assert_eq!(resp1.status_code, Some(200));
    assert!(!rec1.metrics.connection_reused);
    assert!(rec1.metrics.timings.tls_handshake.is_some());
    assert!(rec1.metrics.timings.ttfb.is_some());
    assert!(rec1.metrics.structure_hash.is_some());

    let tls = rec1.connection.tls.as_ref().expect("missing QUIC TLS metadata");
    assert_eq!(tls.alpn.as_deref(), Some("h3"));
    assert_eq!(tls.sni.as_deref(), Some("h3.local.test"));
    assert_eq!(tls.peer_cert_sha256.len(), 1);

    let body1 = resp1.body_text_lossy();
    assert!(body1.contains(r#""proto":"h3""#));
    assert!(body1.contains(r#""path":"/gzip""#));
    assert!(
        resp1
            .trailers
            .iter()
            .any(|t| t.name_eq_ignore_ascii_case(b"x-trailer") && t.value_str_lossy() == "h3-verified"),
        "expected HTTP/3 trailer x-trailer: h3-verified, got {:?}",
        resp1.trailers
    );

    // Request 2: must reuse the pooled QUIC connection!
    let mut plan2 = RequestPlan::new(target, WireRequest::post("/items").with_body(r#"{"a":1}"#));
    plan2.options = opts;
    let rec2 = engine.send(plan2).await.expect("H3 POST /items failed");
    let resp2 = rec2.response.as_ref().unwrap();

    assert_eq!(rec2.metrics.protocol, Protocol::Http3);
    assert_eq!(resp2.status_code, Some(200));
    assert!(rec2.metrics.connection_reused);
    assert_ne!(rec1.connection.stream_id, rec2.connection.stream_id);
    assert!(resp2.body_text_lossy().contains(r#""body_len":7"#));
    assert_eq!(srv.connections_accepted.load(Ordering::SeqCst), 1);

    // Verify server received Http3Profile::chrome() SETTINGS + GREASE setting.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let seen_settings = srv.client_settings.lock().await.clone();
    assert!(
        seen_settings.contains(&(0x06, 262144)),
        "expected Chrome H3 SETTINGS_MAX_FIELD_SECTION_SIZE, got {seen_settings:?}"
    );
    assert!(
        seen_settings.iter().any(|&(id, _)| id == 0x1f * 7 + 0x21),
        "expected Chrome H3 GREASE setting, got {seen_settings:?}"
    );
}

/// 2. `SyncStrategy::Http3Burst` staging 15 concurrent QUIC streams on one shared connection
///    and releasing simultaneously.
#[tokio::test]
async fn h3_burst_15_streams_coalesced_release() {
    let srv = spawn_local_h3_server("burst.h3.test").await;
    let engine = HttpEngineBuilder::new().build().unwrap();

    let target = Target::https("burst.h3.test", srv.addr.port())
        .with_resolve_override(srv.addr)
        .with_protocol(ProtocolPreference::Http3Only);

    let mut tls = engine_core::TlsProfile::default();
    tls.extra_root_certs_pem.push(srv.cert_pem.clone());
    tls.alpn_protocols = Some(vec![b"h3".to_vec()]);

    let mut batch = engine.batch(SyncStrategy::Http3Burst);
    for i in 0..15 {
        let mut plan = RequestPlan::new(
            target.clone(),
            WireRequest::post(format!("/race/{i}")).with_body(format!(r#"{{"attempt":{i}}}"#)),
        );
        plan.options.tls_profile = Some(tls.clone());
        batch.queue(plan);
    }

    let prep = batch.prepare().await.expect("H3 burst prepare failed");
    assert_eq!(prep.staged_count, 15);

    let res = batch.release().await.expect("H3 burst release failed");
    assert_eq!(res.exchanges.len(), 15);
    assert_eq!(srv.connections_accepted.load(Ordering::SeqCst), 1);
    assert_eq!(srv.requests_handled.load(Ordering::SeqCst), 15);

    let mut stream_ids = std::collections::HashSet::new();
    for (i, ex) in res.exchanges.iter().enumerate() {
        assert!(ex.error.is_none(), "item {i} failed: {:?}", ex.error);
        assert_eq!(ex.metrics.protocol, Protocol::Http3);
        let resp = ex.response.as_ref().unwrap();
        assert_eq!(resp.status_code, Some(200));
        assert!(resp.body_text_lossy().contains(&format!("/race/{i}")));
        stream_ids.insert(ex.connection.stream_id.unwrap());
    }
    assert_eq!(stream_ids.len(), 15);
    assert!(
        res.send_spread < Duration::from_millis(50),
        "expected tight H3 burst send spread, got {:?}",
        res.send_spread
    );
}

/// 3. `H3PinnedConnection`: raw unknown H3 frames (`WireRequest::RawFrames`) + QUIC DATAGRAM echo.
#[tokio::test]
async fn h3_pinned_connection_raw_frames_and_quic_datagram() {
    let srv = spawn_local_h3_server("pinned.h3.test").await;
    let engine = HttpEngineBuilder::new().build().unwrap();

    let target = Target::https("pinned.h3.test", srv.addr.port())
        .with_resolve_override(srv.addr)
        .with_protocol(ProtocolPreference::Http3Only);

    let mut tls = engine_core::TlsProfile::default();
    tls.extra_root_certs_pem.push(srv.cert_pem.clone());
    tls.alpn_protocols = Some(vec![b"h3".to_vec()]);

    let mut conn = engine
        .connect(
            &target,
            ConnectOptions {
                tls_profile: Some(tls),
                http3_profile: Some(Http3Profile::default()),
                ..Default::default()
            },
        )
        .await
        .expect("H3 pinned connect failed");

    assert_eq!(conn.protocol(), Protocol::Http3);

    // Send WireRequest::RawFrames containing QPACK HEADERS + custom unknown H3 frame 0x21.
    let raw_req = WireRequest::frames(vec![
        RawFrame {
            frame_type: frame_type::HEADERS as u8,
            flags: 0,
            stream_id: None,
            payload: RawFramePayload::Headers {
                fields: vec![
                    HpackField {
                        name: Bytes::from_static(b":method"),
                        value: Bytes::from_static(b"GET"),
                        never_index: false,
                    },
                    HpackField {
                        name: Bytes::from_static(b":scheme"),
                        value: Bytes::from_static(b"https"),
                        never_index: false,
                    },
                    HpackField {
                        name: Bytes::from_static(b":authority"),
                        value: Bytes::from_static(b"pinned.h3.test"),
                        never_index: false,
                    },
                    HpackField {
                        name: Bytes::from_static(b":path"),
                        value: Bytes::from_static(b"/raw-frame"),
                        never_index: false,
                    },
                ],
                encoding: HpackEncodingPolicy::Standard,
            },
        },
        RawFrame {
            frame_type: 0x21,
            flags: 0,
            stream_id: None,
            payload: RawFramePayload::Opaque {
                bytes: Bytes::from_static(b"custom-h3-frame-payload"),
            },
        },
    ]);

    let rec = conn
        .send(raw_req, RequestOptions::default())
        .await
        .expect("H3 RawFrames send failed");
    assert_eq!(rec.response.as_ref().unwrap().status_code, Some(200));

    let seen_custom = srv.custom_frames_seen.lock().await.clone();
    assert_eq!(
        seen_custom,
        vec![(0x21, Bytes::from_static(b"custom-h3-frame-payload"))]
    );

    // Send RFC 9221 QUIC DATAGRAM and verify echo.
    conn.write_raw(b"hello-quic-datagram")
        .await
        .expect("QUIC send_datagram failed");
    let mut buf = [0u8; 64];
    let n = conn
        .read_raw(&mut buf, Duration::from_secs(2))
        .await
        .expect("QUIC read_datagram failed");
    assert_eq!(&buf[..n], b"echo:hello-quic-datagram");
}

/// 4. Composite `ClientFingerprintProfile` header ordering (`chrome` vs `firefox`) and
///    `FixupPolicy::verbatim()` preservation.
#[tokio::test]
async fn browser_fingerprint_profile_header_order_vs_verbatim() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let captured = Arc::new(Mutex::new(Vec::<String>::new()));
    let cap_srv = captured.clone();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let cap = cap_srv.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                if let Ok(n) = sock.read(&mut buf).await {
                    if n > 0 {
                        cap.lock()
                            .await
                            .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                            .await;
                    }
                }
            });
        }
    });

    let engine = HttpEngineBuilder::new().build().unwrap();
    let target = Target::http("127.0.0.1", addr.port());

    let make_req = || {
        WireRequest::get("/order")
            .with_header("Accept-Language", "en-US")
            .with_header("Accept-Encoding", "gzip")
            .with_header("Accept", "*/*")
            .with_header("User-Agent", "TestAgent/1.0")
            .with_header("Sec-CH-UA", "\"Chromium\"")
    };

    // Chrome order: Sec-CH-UA -> User-Agent -> Accept -> Accept-Encoding -> Accept-Language
    let mut p_chrome = RequestPlan::new(target.clone(), make_req());
    p_chrome.options.client_fingerprint = Some(ClientFingerprintProfile::chrome());
    engine.send(p_chrome).await.unwrap();

    // Firefox order: User-Agent -> Accept -> Accept-Language -> Accept-Encoding -> Sec-CH-UA
    let mut p_ff = RequestPlan::new(target.clone(), make_req());
    p_ff.options.client_fingerprint = Some(ClientFingerprintProfile::firefox());
    engine.send(p_ff).await.unwrap();

    // Verbatim mode MUST NOT reorder even when a fingerprint profile is attached!
    let mut p_verbatim = RequestPlan::new(
        target,
        make_req()
            .with_header("Host", format!("127.0.0.1:{}", addr.port()))
            .with_fixups(FixupPolicy::verbatim()),
    );
    p_verbatim.options.client_fingerprint = Some(ClientFingerprintProfile::chrome());
    engine.send(p_verbatim).await.unwrap();

    let wires = captured.lock().await;
    assert_eq!(wires.len(), 3);

    let header_names = |raw: &str| -> Vec<String> {
        raw.lines()
            .skip(1)
            .take_while(|l| !l.is_empty())
            .filter_map(|l| l.split_once(':').map(|(k, _)| k.to_string()))
            .filter(|k| !k.eq_ignore_ascii_case("host"))
            .collect()
    };

    assert_eq!(
        header_names(&wires[0]),
        vec![
            "Sec-CH-UA",
            "User-Agent",
            "Accept",
            "Accept-Encoding",
            "Accept-Language"
        ]
    );
    assert_eq!(
        header_names(&wires[1]),
        vec![
            "User-Agent",
            "Accept",
            "Accept-Language",
            "Accept-Encoding",
            "Sec-CH-UA"
        ]
    );
    assert_eq!(
        header_names(&wires[2]),
        vec![
            "Accept-Language",
            "Accept-Encoding",
            "Accept",
            "User-Agent",
            "Sec-CH-UA"
        ]
    );
}

/// 5. Live external HTTP/3 interoperability test against Cloudflare's public QUIC test endpoint.
#[tokio::test]
#[ignore = "live external HTTP/3 interoperability test against https://cloudflare-quic.com/"]
async fn live_h3_cloudflare_quic_interop() {
    let engine = HttpEngineBuilder::new().build().unwrap();
    let target = Target::https("cloudflare-quic.com", 443)
        .with_protocol(ProtocolPreference::Http3Only);

    let mut plan = RequestPlan::new(
        target,
        WireRequest::get("/")
            .with_header("User-Agent", "http-engine-h3-interop/0.1")
            .with_header("Accept", "text/html,*/*;q=0.8")
            .with_header("Accept-Encoding", "gzip, deflate, br"),
    );
    plan.options.protocol = Some(ProtocolPreference::Http3Only);

    let rec = engine.send(plan).await.expect("live H3 GET / failed");
    let resp = rec.response.as_ref().unwrap();
    println!(
        "[LIVE H3 cloudflare-quic.com] proto={:?} status={:?} wire={}B decoded={}B quic_hs={:?} ttfb={:?} total={:?}",
        rec.metrics.protocol,
        resp.status_code,
        rec.metrics.response_body_wire_bytes,
        rec.metrics.response_body_decoded_bytes,
        rec.metrics.timings.tls_handshake,
        rec.metrics.timings.ttfb,
        rec.metrics.timings.total,
    );
    assert_eq!(rec.metrics.protocol, Protocol::Http3);
    assert_eq!(resp.status_code, Some(200));
    assert!(rec.metrics.response_body_decoded_bytes > 100);
}
