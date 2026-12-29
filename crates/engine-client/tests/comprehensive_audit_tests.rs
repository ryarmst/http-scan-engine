use std::collections::BTreeMap;
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use bytes::{Bytes, BytesMut};
use engine_client::{
    header_placement, HttpEngine, HttpEngineBuilder, MemorySink, SqliteSink,
};
use engine_core::{
    CombinatorMode, Criterion, CriterionKind, EngineEvent, HpackEncodingPolicy, HpackField,
    InsertionOp, InsertionPoint, JobState, JwtPart, LayerCodec, LocatorStep, ParseAnomaly,
    PayloadSource, Protocol, ProtocolPreference, ProxyConfig, RateBudget, RateBudgetKey,
    RatePolicy, RequestOptions, RequestPlan, SafetyPolicy, ScanJobSpec, SessionSlotSpec,
    SessionSlotUpdate, SessionVerifyCheck, SlotConnectionAffinity, SyncStrategy, Target,
    WireRequest, WorkloadSpec, SCAN_IR_VERSION,
};
use engine_h2::{
    encode_ping, encode_rst_stream, encode_settings_ack, encode_wire_frame,
    extract_headers_fragment, flags, frame_type, try_decode_wire_frame, HpackDecoder, HpackEncoder,
    CLIENT_PREFACE,
};
use engine_transport::tls_profile_with_root_pem;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use rustls::pki_types::PrivateKeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

/// 1. HTTP/1.1 edge cases: interim `100 Continue`, `HEAD` with Content-Length, `204`,
/// HTTP/1.0 close-delimited body, premature EOF anomaly, `deflate` + corrupted `gzip` fallback.
#[tokio::test]
async fn h1_edge_cases_interim_100_head_204_close_delimited_premature_eof_and_deflate() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    let first = raw.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("GET");
                    let path = parts.next().unwrap_or("/");

                    match (method, path) {
                        (_, "/continue") => {
                            let resp = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nafter-100";
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.flush().await;
                        }
                        ("HEAD", "/head") => {
                            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 99999\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.flush().await;
                        }
                        (_, "/no-content") => {
                            let resp = "HTTP/1.1 204 No Content\r\nX-Empty: yes\r\n\r\n";
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.flush().await;
                        }
                        (_, "/close-delimited") => {
                            let resp = "HTTP/1.0 200 OK\r\n\r\neof-body-data";
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.shutdown().await;
                            break;
                        }
                        (_, "/premature-eof") => {
                            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nshort12345";
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.shutdown().await;
                            break;
                        }
                        (_, "/deflate") => {
                            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                            enc.write_all(b"deflated-payload-ok").unwrap();
                            let bytes = enc.finish().unwrap();
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: {}\r\n\r\n",
                                bytes.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(&bytes).await;
                            let _ = sock.flush().await;
                        }
                        (_, "/bad-gzip") => {
                            let resp = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 8\r\n\r\nNOT_GZIP";
                            let _ = sock.write_all(resp.as_bytes()).await;
                            let _ = sock.flush().await;
                        }
                        _ => break,
                    }
                }
            });
        }
    });

    let engine = HttpEngineBuilder::new().build().unwrap();
    let t = Target::http("127.0.0.1", addr.port());

    // 100 Continue skipped -> final 200 OK returned!
    let r_100 = engine
        .send(RequestPlan::new(t.clone(), WireRequest::post("/continue").with_body("x")))
        .await
        .unwrap();
    assert_eq!(r_100.metrics.status_code, Some(200));
    assert_eq!(r_100.response.unwrap().body_text_lossy(), "after-100");

    // HEAD with Content-Length: 99999 returns immediately without waiting for body bytes.
    let r_head = engine
        .send(RequestPlan::new(t.clone(), WireRequest::head("/head")))
        .await
        .unwrap();
    assert_eq!(r_head.metrics.status_code, Some(200));
    assert!(r_head.response.unwrap().body.is_empty());

    // 204 No Content
    let r_204 = engine
        .send(RequestPlan::new(t.clone(), WireRequest::get("/no-content")))
        .await
        .unwrap();
    assert_eq!(r_204.metrics.status_code, Some(204));
    assert!(r_204.response.unwrap().body.is_empty());

    // HTTP/1.0 Close-delimited body
    let r_eof = engine
        .send(RequestPlan::new(t.clone(), WireRequest::get("/close-delimited")))
        .await
        .unwrap();
    assert_eq!(r_eof.connection.protocol, Protocol::Http1_1);
    assert_eq!(r_eof.metrics.protocol, Protocol::Http1_0);
    assert_eq!(r_eof.response.unwrap().body_text_lossy(), "eof-body-data");

    // Premature EOF records anomaly + returns partial body
    let r_prem = engine
        .send(RequestPlan::new(t.clone(), WireRequest::get("/premature-eof")))
        .await
        .unwrap();
    let resp_prem = r_prem.response.unwrap();
    assert_eq!(resp_prem.body_text_lossy(), "short12345");
    assert!(resp_prem.anomalies.iter().any(|a| matches!(
        a,
        ParseAnomaly::PrematureEof {
            expected_bytes: Some(100),
            received_bytes: 10
        }
    )));

    // Deflate decompression
    let r_def = engine
        .send(RequestPlan::new(t.clone(), WireRequest::get("/deflate")))
        .await
        .unwrap();
    assert_eq!(
        r_def.response.unwrap().body_text_lossy(),
        "deflated-payload-ok"
    );

    // Corrupted gzip falls back to raw wire bytes + records DecompressionFailed anomaly
    let r_bad = engine
        .send(RequestPlan::new(t, WireRequest::get("/bad-gzip")))
        .await
        .unwrap();
    let resp_bad = r_bad.response.unwrap();
    assert_eq!(resp_bad.body_text_lossy(), "NOT_GZIP");
    assert!(resp_bad
        .anomalies
        .iter()
        .any(|a| matches!(a, ParseAnomaly::DecompressionFailed { .. })));
}

/// 2. End-to-end HTTP CONNECT proxy + SOCKS5 proxy (with username/password auth).
#[tokio::test]
async fn proxy_http_connect_and_socks5_with_auth() {
    // Backend target server
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = target_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if let Ok(n) = sock.read(&mut buf).await {
                    if n > 0 {
                        let resp = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nvia-tunnel";
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.flush().await;
                    }
                }
            });
        }
    });

    // Mock HTTP CONNECT proxy requiring Basic auth `user:pass`
    let http_proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_proxy_addr = http_proxy_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut client, _)) = http_proxy_listener.accept().await {
            let mut buf = [0u8; 1024];
            let n = client.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            let expected_auth = format!(
                "Proxy-Authorization: Basic {}",
                base64::engine::general_purpose::STANDARD.encode("user:pass")
            );
            assert!(req.starts_with("CONNECT "));
            assert!(req.contains(&expected_auth));
            let mut upstream = TcpStream::connect(target_addr).await.unwrap();
            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        }
    });

    // Mock SOCKS5 proxy requiring RFC 1929 username/password auth (`suser:spass`)
    let socks_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_addr = socks_listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut client, _)) = socks_listener.accept().await {
            let mut hdr = [0u8; 4];
            client.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], 0x05);
            // Select username/password auth (0x02)
            client.write_all(&[0x05, 0x02]).await.unwrap();

            let mut auth_hdr = [0u8; 2];
            client.read_exact(&mut auth_hdr).await.unwrap();
            let mut u = vec![0u8; auth_hdr[1] as usize];
            client.read_exact(&mut u).await.unwrap();
            let mut plen = [0u8; 1];
            client.read_exact(&mut plen).await.unwrap();
            let mut p = vec![0u8; plen[0] as usize];
            client.read_exact(&mut p).await.unwrap();
            assert_eq!(&u, b"suser");
            assert_eq!(&p, b"spass");
            client.write_all(&[0x01, 0x00]).await.unwrap();

            // Read CONNECT request
            let mut req_hdr = [0u8; 4];
            client.read_exact(&mut req_hdr).await.unwrap();
            assert_eq!(req_hdr[1], 0x01);
            match req_hdr[3] {
                0x01 => {
                    let mut rest = [0u8; 6];
                    client.read_exact(&mut rest).await.unwrap();
                }
                0x03 => {
                    let mut len = [0u8; 1];
                    client.read_exact(&mut len).await.unwrap();
                    let mut rest = vec![0u8; len[0] as usize + 2];
                    client.read_exact(&mut rest).await.unwrap();
                }
                _ => panic!("unexpected atyp"),
            }

            let mut upstream = TcpStream::connect(target_addr).await.unwrap();
            // Reply success bound to 127.0.0.1:0
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        }
    });

    let engine = HttpEngineBuilder::new().build().unwrap();

    // Test HTTP CONNECT proxy
    let mut p1 = RequestPlan::new(
        Target::http("127.0.0.1", target_addr.port()),
        WireRequest::get("/via-connect"),
    );
    p1.options.proxy = Some(ProxyConfig::HttpConnect {
        host: "127.0.0.1".into(),
        port: http_proxy_addr.port(),
        username: Some("user".into()),
        password: Some("pass".into()),
    });
    let r1 = engine.send(p1).await.unwrap();
    assert_eq!(r1.response.unwrap().body_text_lossy(), "via-tunnel");

    // Test SOCKS5 proxy
    let mut p2 = RequestPlan::new(
        Target::http("127.0.0.1", target_addr.port()),
        WireRequest::get("/via-socks5"),
    );
    p2.options.proxy = Some(ProxyConfig::Socks5 {
        host: "127.0.0.1".into(),
        port: socks_addr.port(),
        username: Some("suser".into()),
        password: Some("spass".into()),
    });
    let r2 = engine.send(p2).await.unwrap();
    assert_eq!(r2.response.unwrap().body_text_lossy(), "via-tunnel");
}

/// 3. HTTP/2 resilience: 200 KiB response (automatic WINDOW_UPDATE replenishment),
/// HEADERS+CONTINUATION + PADDED DATA, and HTTPS `Http2SinglePacket` surviving a mid-batch `RST_STREAM`.
#[tokio::test]
async fn h2_flow_control_continuation_padded_and_https_single_packet_rst_resilience() {
    let cert = rcgen::generate_simple_self_signed(vec!["h2edge.local.test".into()]).unwrap();
    let cert_der = cert.cert.der().clone();
    let cert_pem = cert.cert.pem().into_bytes();
    let key_der = PrivateKeyDer::try_from(cert.key_pair.serialize_der()).unwrap();

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    server_cfg.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let win_updates_seen = Arc::new(AtomicUsize::new(0));
    let wu_c = win_updates_seen.clone();

    tokio::spawn(async move {
        // Conn 1: Large 200 KiB response with HEADERS + CONTINUATION + PADDED DATA.
        let (s1, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(s1).await.unwrap();
        let mut pref = [0u8; 24];
        tls.read_exact(&mut pref).await.unwrap();
        assert_eq!(&pref, CLIENT_PREFACE);

        let mut rbuf = BytesMut::new();
        let mut hdec = HpackDecoder::new(65536);
        let mut henc = HpackEncoder::default();

        loop {
            let mut tmp = [0u8; 8192];
            let n = tls.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            rbuf.extend_from_slice(&tmp[..n]);
            while let Some(f) = try_decode_wire_frame(&mut rbuf) {
                match f.header.frame_type {
                    frame_type::SETTINGS if (f.header.flags & flags::ACK) == 0 => {
                        let mut ack = BytesMut::new();
                        encode_settings_ack(&mut ack);
                        tls.write_all(&ack).await.unwrap();
                        tls.flush().await.unwrap();
                    }
                    frame_type::WINDOW_UPDATE => {
                        wu_c.fetch_add(1, Ordering::SeqCst);
                    }
                    frame_type::HEADERS => {
                        let frag = extract_headers_fragment(&f).unwrap();
                        let _ = hdec.decode(frag).unwrap();
                        let sid = f.header.stream_id;

                        // Encode headers and split across HEADERS + CONTINUATION!
                        let mut hblock = BytesMut::new();
                        henc.encode(
                            &[
                                HpackField {
                                    name: Bytes::from_static(b":status"),
                                    value: Bytes::from_static(b"200"),
                                    never_index: false,
                                },
                                HpackField {
                                    name: Bytes::from_static(b"x-split"),
                                    value: Bytes::from_static(b"continuation-ok"),
                                    never_index: false,
                                },
                            ],
                            HpackEncodingPolicy::Standard,
                            &mut hblock,
                        );
                        let split = hblock.len() / 2;
                        let mut out = BytesMut::new();
                        encode_wire_frame(frame_type::HEADERS, 0, sid, &hblock[..split], &mut out);
                        encode_wire_frame(
                            frame_type::CONTINUATION,
                            flags::END_HEADERS,
                            sid,
                            &hblock[split..],
                            &mut out,
                        );

                        // Send 200 KiB of data in 16 KiB chunks, with PADDED flag on first chunk!
                        let big = vec![b'B'; 200 * 1024];
                        for (ci, chunk) in big.chunks(16380).enumerate() {
                            let is_last = (ci + 1) * 16380 >= big.len();
                            let fl = if is_last { flags::END_STREAM } else { 0 };
                            if ci == 0 {
                                let mut padded = BytesMut::with_capacity(1 + chunk.len() + 3);
                                padded.extend_from_slice(&[3u8]); // pad len = 3
                                padded.extend_from_slice(chunk);
                                padded.extend_from_slice(&[0u8; 3]);
                                encode_wire_frame(
                                    frame_type::DATA,
                                    fl | flags::PADDED,
                                    sid,
                                    &padded,
                                    &mut out,
                                );
                            } else {
                                encode_wire_frame(frame_type::DATA, fl, sid, chunk, &mut out);
                            }
                        }
                        tls.write_all(&out).await.unwrap();
                        tls.flush().await.unwrap();
                    }
                    _ => {}
                }
            }
            if wu_c.load(Ordering::SeqCst) >= 2 {
                break;
            }
        }

        // Conn 2: HTTPS 6-stream single-packet batch where stream #5 gets RST_STREAM!
        let (s2, _) = listener.accept().await.unwrap();
        let mut tls2 = acceptor.accept(s2).await.unwrap();
        tls2.read_exact(&mut pref).await.unwrap();
        let mut rbuf2 = BytesMut::new();
        let mut henc2 = HpackEncoder::default();
        let mut done_streams = Vec::new();
        loop {
            let mut tmp = [0u8; 8192];
            let n = tls2.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            rbuf2.extend_from_slice(&tmp[..n]);
            while let Some(f) = try_decode_wire_frame(&mut rbuf2) {
                match f.header.frame_type {
                    frame_type::SETTINGS if (f.header.flags & flags::ACK) == 0 => {
                        let mut ack = BytesMut::new();
                        encode_settings_ack(&mut ack);
                        tls2.write_all(&ack).await.unwrap();
                        tls2.flush().await.unwrap();
                    }
                    frame_type::PING if (f.header.flags & flags::ACK) == 0 => {
                        let mut op = [0u8; 8];
                        op.copy_from_slice(&f.payload);
                        let mut ack = BytesMut::new();
                        encode_ping(op, true, &mut ack);
                        tls2.write_all(&ack).await.unwrap();
                        tls2.flush().await.unwrap();
                    }
                    frame_type::DATA if (f.header.flags & flags::END_STREAM) != 0 => {
                        done_streams.push(f.header.stream_id);
                    }
                    _ => {}
                }
            }
            if done_streams.len() == 6 {
                let mut out = BytesMut::new();
                for &sid in &done_streams {
                    if sid == 5 {
                        encode_rst_stream(sid, 0x08 /* CANCEL */, &mut out);
                    } else {
                        let mut hb = BytesMut::new();
                        henc2.encode(
                            &[HpackField {
                                name: Bytes::from_static(b":status"),
                                value: Bytes::from_static(b"200"),
                                never_index: false,
                            }],
                            HpackEncodingPolicy::Standard,
                            &mut hb,
                        );
                        encode_wire_frame(
                            frame_type::HEADERS,
                            flags::END_HEADERS,
                            sid,
                            &hb,
                            &mut out,
                        );
                        encode_wire_frame(
                            frame_type::DATA,
                            flags::END_STREAM,
                            sid,
                            format!("ok-{sid}").as_bytes(),
                            &mut out,
                        );
                    }
                }
                tls2.write_all(&out).await.unwrap();
                tls2.flush().await.unwrap();
                break;
            }
        }
    });

    let engine = HttpEngineBuilder::new().build().unwrap();
    let target = Target::https("h2edge.local.test", addr.port())
        .with_resolve_override(addr)
        .with_protocol(ProtocolPreference::Http2Only);
    let opts = RequestOptions {
        tls_profile: Some(tls_profile_with_root_pem(cert_pem)),
        max_response_body_bytes: Some(256 * 1024),
        ..RequestOptions::default()
    };

    // Part A: 200 KiB response + CONTINUATION + PADDED DATA
    let big_rec = engine
        .send(RequestPlan::new(target.clone(), WireRequest::get("/big")).with_options(opts.clone()))
        .await
        .unwrap();
    assert_eq!(big_rec.metrics.status_code, Some(200));
    assert_eq!(big_rec.metrics.response_body_decoded_bytes, 200 * 1024);
    assert_eq!(
        big_rec
            .response
            .as_ref()
            .unwrap()
            .header(b"x-split")
            .unwrap()
            .value_str_lossy(),
        "continuation-ok"
    );

    // Part B: HTTPS 6-stream single-packet batch surviving stream #5 RST_STREAM!
    let mut gate = engine.batch(SyncStrategy::Http2SinglePacket {
        warm_ping: true,
        use_tcp_cork: true,
        final_frame_split_bytes: 1,
    });
    for i in 0..6 {
        gate.queue(
            RequestPlan::new(
                target.clone(),
                WireRequest::post(format!("/s/{i}")).with_body("payload"),
            )
            .with_options(opts.clone()),
        );
    }
    let res = gate.release().await.unwrap();
    assert_eq!(res.exchanges.len(), 6);
    // Stream IDs are 1, 3, 5, 7, 9, 11 -> index 2 is stream 5 (RST_STREAM)!
    assert!(res.exchanges[2].error.is_some());
    for (idx, ex) in res.exchanges.iter().enumerate() {
        if idx != 2 {
            assert!(ex.error.is_none(), "idx {idx} failed unexpectedly");
            assert_eq!(ex.metrics.status_code, Some(200));
        }
    }
}

/// 4. All 4 CombinatorModes (`Sniper`, `BatteringRam`, `Pitchfork`, `ClusterBomb`) +
/// InsertionOps (`Append`, `Prepend`, `Delete`, `Duplicate`, `InjectName`, `DelimitedItem`, `JwtPart`).
#[tokio::test]
async fn combinators_and_advanced_insertion_ops() {
    // Unit-check advanced InsertionOps directly
    let base = WireRequest::get("/search?a=1&scopes=read,write");
    let dup = base
        .apply_insertions(&[(
            &InsertionPoint::simple(
                "a",
                LocatorStep::QueryParam {
                    name: "a".into(),
                    occurrence: None,
                },
            )
            .with_op(InsertionOp::Duplicate),
            b"2",
        )])
        .unwrap();
    assert_eq!(dup.target_bytes().unwrap(), b"/search?a=1&a=2&scopes=read,write");

    let del = base
        .apply_insertions(&[(
            &InsertionPoint::simple(
                "a",
                LocatorStep::QueryParam {
                    name: "a".into(),
                    occurrence: None,
                },
            )
            .with_op(InsertionOp::Delete),
            b"",
        )])
        .unwrap();
    assert_eq!(del.target_bytes().unwrap(), b"/search?scopes=read,write");

    let delim = base
        .apply_insertions(&[(
            &InsertionPoint::chained(
                "scope1",
                vec![
                    LocatorStep::QueryParam {
                        name: "scopes".into(),
                        occurrence: None,
                    },
                    LocatorStep::DelimitedItem {
                        delimiter: ",".into(),
                        index: 1,
                    },
                ],
            )
            .with_op(InsertionOp::Append),
            b":admin",
        )])
        .unwrap();
    assert_eq!(
        delim.target_bytes().unwrap(),
        b"/search?a=1&scopes=read,write:admin"
    );

    // JWT payload claim mutation
    let b64 = |s: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s);
    let jwt = format!("{}.{}.sig", b64(r#"{"alg":"HS256"}"#), b64(r#"{"sub":"u1","role":"user"}"#));
    let jwt_req = WireRequest::get("/me").with_header("X-Token", jwt);
    let jwt_mut = jwt_req
        .apply_insertions(&[(
            &InsertionPoint::chained(
                "jwt-role",
                vec![
                    LocatorStep::HeaderValue {
                        name: Bytes::from_static(b"X-Token"),
                        occurrence: None,
                    },
                    LocatorStep::DecodeLayer {
                        codec: LayerCodec::JwtPart {
                            part: JwtPart::Payload,
                            re_sign: None,
                        },
                    },
                    LocatorStep::JsonPointer {
                        pointer: "/role".into(),
                    },
                ],
            ),
            b"admin",
        )])
        .unwrap();
    if let WireRequest::Structured { headers, .. } = jwt_mut {
        let tok = headers[0].value_str_lossy();
        let parts: Vec<&str> = tok.split('.').collect();
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(parts[1])
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(v["role"], "admin");
        assert_eq!(parts[2], "sig");
    }

    // Verify ClusterBomb (2 x 3 = 6) and Pitchfork (min(2,3) = 2) over live loopback server
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                        .await;
                    let _ = s.flush().await;
                }
            });
        }
    });

    let engine = HttpEngineBuilder::new().build().unwrap();
    let mut sets = BTreeMap::new();
    sets.insert(
        "s1".into(),
        PayloadSource::Inline {
            sha256: None,
            items: vec!["a".into(), "b".into()],
        },
    );
    sets.insert(
        "s2".into(),
        PayloadSource::Inline {
            sha256: None,
            items: vec!["1".into(), "2".into(), "3".into()],
        },
    );
    let ips = vec![
        InsertionPoint::simple(
            "p1",
            LocatorStep::QueryParam {
                name: "x".into(),
                occurrence: None,
            },
        ),
        InsertionPoint::simple(
            "p2",
            LocatorStep::QueryParam {
                name: "y".into(),
                occurrence: None,
            },
        ),
    ];

    for (mode, expected) in [
        (CombinatorMode::ClusterBomb, 6u64),
        (CombinatorMode::Pitchfork, 2u64),
        (CombinatorMode::BatteringRam, 2u64),
        (CombinatorMode::Sniper, 4u64),
    ] {
        let spec = ScanJobSpec {
            schema_version: SCAN_IR_VERSION.into(),
            job_id: None,
            name: format!("comb-{mode:?}"),
            metadata: BTreeMap::new(),
            session_slots: Vec::new(),
            payload_sets: sets.clone(),
            workload: WorkloadSpec::Templated {
                base: RequestPlan::new(
                    Target::http("127.0.0.1", addr.port()),
                    WireRequest::get("/t?x=0&y=0"),
                ),
                insertion_points: ips.clone(),
                payload_set_refs: vec!["s1".into(), "s2".into()],
                attack_mode: mode,
                baseline: None,
            },
            execution: Default::default(),
            rate: RatePolicy::default().with_max_concurrency(4),
            safety: SafetyPolicy::disabled(),
            triggers: Vec::new(),
            retention: Default::default(),
        };
        let sink = Arc::new(MemorySink::new());
        let summary = engine
            .start_job(spec, sink)
            .await
            .unwrap()
            .wait()
            .await
            .unwrap();
        assert_eq!(summary.completed, expected, "wrong count for {mode:?}");
    }
}

/// 5. Concurrent single-flight session refresh (8 in-flight 401s -> verify_session runs ONCE,
/// SlotAuthExpired fires ONCE, all 8 succeed after refresh) + shared cross-job Host RateBudget.
#[tokio::test]
async fn concurrent_single_flight_refresh_and_shared_host_rate_budget() {
    let verify_calls = Arc::new(AtomicUsize::new(0));
    let vc_c = verify_calls.clone();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let vc = vc_c.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    let path = raw
                        .lines()
                        .next()
                        .unwrap_or("")
                        .split_whitespace()
                        .nth(1)
                        .unwrap_or("/");
                    let fresh = raw.contains("Authorization: Bearer NEW");
                    let (status, body) = if path == "/me" {
                        vc.fetch_add(1, Ordering::SeqCst);
                        if fresh {
                            (200, "ok")
                        } else {
                            (401, "expired")
                        }
                    } else if fresh || path == "/budget" {
                        (200, "ok")
                    } else {
                        (401, "expired")
                    };
                    let resp = format!(
                        "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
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

    // Part A: 8 concurrent in-flight 401s on one slot -> single-flight verify!
    let slot = SessionSlotSpec {
        slot_id: "u1".into(),
        state_id: Some("st_u1".into()),
        placements: vec![header_placement(b"Authorization", "Bearer OLD")],
        vars: BTreeMap::new(),
        cookies: Vec::new(),
        cookie_jar: false,
        connection_affinity: SlotConnectionAffinity::Pooled,
        expires_after_secs: None,
        refresh_margin_secs: None,
        suspect_expired: vec![Criterion {
            kind: CriterionKind::Simple,
            context: None,
            condition: "$statusCode == 401".into(),
        }],
        verify_session: Some(SessionVerifyCheck {
            request: RequestPlan::new(target.clone(), WireRequest::get("/me")),
            valid_criteria: vec![Criterion {
                kind: CriterionKind::Simple,
                context: None,
                condition: "$statusCode == 200".into(),
            }],
        }),
        max_auth_retries: 2,
    };

    let items: Vec<RequestPlan> = (0..8)
        .map(|i| {
            let mut p = RequestPlan::new(target.clone(), WireRequest::get(format!("/r/{i}")));
            p.options.session_slot = Some("u1".into());
            p
        })
        .collect();

    let spec = ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "single-flight".into(),
        metadata: BTreeMap::new(),
        session_slots: vec![slot],
        payload_sets: BTreeMap::new(),
        workload: WorkloadSpec::Requests { items },
        execution: Default::default(),
        rate: RatePolicy::default().with_max_concurrency(8),
        safety: SafetyPolicy::disabled(),
        triggers: Vec::new(),
        retention: Default::default(),
    };

    let sink = Arc::new(MemorySink::new());
    let handle = engine.start_job(spec, sink.clone()).await.unwrap();
    let mut evs = handle.subscribe();
    let mut expired_events = 0usize;

    loop {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(5)) => panic!("timed out waiting for SlotAuthExpired"),
            ev = evs.recv() => {
                if let Ok(EngineEvent::SlotAuthExpired { slot_id, .. }) = ev {
                    expired_events += 1;
                    // Give sibling tasks a brief moment to hit the verify lock too
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    handle
                        .update_session_slot(
                            &slot_id,
                            SessionSlotUpdate {
                                placements: Some(vec![header_placement(
                                    b"Authorization",
                                    "Bearer NEW",
                                )]),
                                ..Default::default()
                            },
                            true,
                        )
                        .await
                        .unwrap();
                    break;
                }
            }
        }
    }

    let summary = handle.wait().await.unwrap();
    assert_eq!(summary.final_state, JobState::Completed);
    assert_eq!(summary.completed, 8);
    assert_eq!(expired_events, 1);
    assert_eq!(
        verify_calls.load(Ordering::SeqCst),
        1,
        "single-flight verification must run /me exactly ONCE for 8 concurrent 401s"
    );
    assert!(sink
        .records_snapshot()
        .iter()
        .all(|r| r.metrics.status_code == Some(200)));

    // Part B: Shared engine-wide Host RateBudget spanning TWO concurrent jobs!
    engine
        .set_rate_budgets(vec![RateBudget {
            key: RateBudgetKey::Host {
                host: "127.0.0.1".into(),
            },
            max_requests: 4,
            window: Duration::from_millis(120),
        }])
        .await;

    let make_budget_job = |name: &str| ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: name.into(),
        metadata: BTreeMap::new(),
        session_slots: Vec::new(),
        payload_sets: BTreeMap::new(),
        workload: WorkloadSpec::Requests {
            items: (0..4)
                .map(|_| RequestPlan::new(target.clone(), WireRequest::get("/budget")))
                .collect(),
        },
        execution: Default::default(),
        rate: RatePolicy::default().with_max_concurrency(4),
        safety: SafetyPolicy::disabled(),
        triggers: Vec::new(),
        retention: Default::default(),
    };

    let start = Instant::now();
    let j1 = engine
        .start_job(make_budget_job("j1"), Arc::new(MemorySink::new()))
        .await
        .unwrap();
    let j2 = engine
        .start_job(make_budget_job("j2"), Arc::new(MemorySink::new()))
        .await
        .unwrap();
    let (s1, s2) = tokio::join!(j1.wait(), j2.wait());
    let elapsed = start.elapsed();
    assert_eq!(s1.unwrap().completed, 4);
    assert_eq!(s2.unwrap().completed, 4);
    assert!(
        elapsed >= Duration::from_millis(100),
        "8 requests across 2 jobs with shared 4-per-120ms budget completed too fast: {elapsed:?}"
    );
}

/// 6. 500-exchange concurrent stress test into an on-disk WAL-mode SQLite sink.
#[tokio::test]
async fn sqlite_wal_500_concurrent_exchanges_stress() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"ok\":true  }")
                        .await;
                    let _ = s.flush().await;
                }
            });
        }
    });

    let db_path = std::env::temp_dir().join(format!(
        "http_engine_stress_{}.db",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&db_path);
    let sqlite = Arc::new(SqliteSink::open(&db_path).unwrap());

    let engine = HttpEngineBuilder::new()
        .with_max_idle_per_host(32)
        .build()
        .unwrap();
    let target = Target::http("127.0.0.1", addr.port());

    let mut sets = BTreeMap::new();
    sets.insert(
        "range500".into(),
        PayloadSource::IntRange {
            start: 1,
            end: 500,
            step: 1,
        },
    );
    let spec = ScanJobSpec {
        schema_version: SCAN_IR_VERSION.into(),
        job_id: None,
        name: "stress-500".into(),
        metadata: BTreeMap::new(),
        session_slots: Vec::new(),
        payload_sets: sets,
        workload: WorkloadSpec::Templated {
            base: RequestPlan::new(target, WireRequest::get("/stress?n=0")),
            insertion_points: vec![InsertionPoint::simple(
                "n",
                LocatorStep::QueryParam {
                    name: "n".into(),
                    occurrence: None,
                },
            )],
            payload_set_refs: vec!["range500".into()],
            attack_mode: CombinatorMode::Sniper,
            baseline: None,
        },
        execution: Default::default(),
        rate: RatePolicy::default().with_max_concurrency(16),
        safety: SafetyPolicy::disabled(),
        triggers: Vec::new(),
        retention: Default::default(),
    };

    let handle = engine.start_job(spec, sqlite.clone()).await.unwrap();
    let job_id = handle.id().prefixed();
    let summary = handle.wait().await.unwrap();

    assert_eq!(summary.final_state, JobState::Completed);
    assert_eq!(summary.completed, 500);
    assert_eq!(sqlite.count_for_job(&job_id).unwrap(), 500);

    // Clean up temp WAL files.
    drop(sqlite);
    let _ = std::fs::remove_file(&db_path);
    let _ = std::fs::remove_file(format!("{}-wal", db_path.display()));
    let _ = std::fs::remove_file(format!("{}-shm", db_path.display()));
}
