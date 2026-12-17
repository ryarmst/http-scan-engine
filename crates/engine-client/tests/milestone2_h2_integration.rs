use std::collections::HashMap;
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use engine_client::{HttpEngine, HttpEngineBuilder};
use engine_core::{
    ClientFingerprintProfile, ConnectOptions, HpackEncodingPolicy, HpackField, Http2Profile,
    Protocol, ProtocolPreference, RawFrame, RawFramePayload, RequestOptions, RequestPlan,
    SyncStrategy, Target, WireRequest,
};
use engine_h2::{
    decode_settings_entries, encode_ping, encode_settings, encode_settings_ack, encode_wire_frame,
    extract_data_payload, extract_headers_fragment, flags, frame_type, try_decode_wire_frame,
    HpackDecoder, HpackEncoder, WireFrame, CLIENT_PREFACE,
};
use engine_transport::tls_profile_with_root_pem;
use flate2::write::GzEncoder;
use flate2::Compression;
use rustls::pki_types::PrivateKeyDer;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_rustls::TlsAcceptor;

async fn read_h2_frame<S: AsyncRead + Unpin>(
    sock: &mut S,
    buf: &mut BytesMut,
) -> Option<WireFrame> {
    loop {
        if let Some(f) = try_decode_wire_frame(buf) {
            return Some(f);
        }
        let mut tmp = [0u8; 8192];
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn write_h2_response<S: AsyncWrite + Unpin>(
    sock: &mut S,
    enc: &mut HpackEncoder,
    stream_id: u32,
    status: &str,
    extra_headers: &[(&[u8], &[u8])],
    body: &[u8],
    trailers: &[(&[u8], &[u8])],
) {
    let mut fields = vec![HpackField {
        name: Bytes::from_static(b":status"),
        value: Bytes::copy_from_slice(status.as_bytes()),
        never_index: false,
    }];
    for &(n, v) in extra_headers {
        fields.push(HpackField {
            name: Bytes::copy_from_slice(n),
            value: Bytes::copy_from_slice(v),
            never_index: false,
        });
    }
    let mut hdr_block = BytesMut::new();
    enc.encode(&fields, HpackEncodingPolicy::Standard, &mut hdr_block);

    let mut out = BytesMut::new();
    let has_body = !body.is_empty();
    let has_trailers = !trailers.is_empty();
    let hdr_flags = if !has_body && !has_trailers {
        flags::END_HEADERS | flags::END_STREAM
    } else {
        flags::END_HEADERS
    };
    encode_wire_frame(frame_type::HEADERS, hdr_flags, stream_id, &hdr_block, &mut out);

    if has_body {
        let data_flags = if has_trailers { 0 } else { flags::END_STREAM };
        encode_wire_frame(frame_type::DATA, data_flags, stream_id, body, &mut out);
    }

    if has_trailers {
        let tr_fields: Vec<HpackField> = trailers
            .iter()
            .map(|&(n, v)| HpackField {
                name: Bytes::copy_from_slice(n),
                value: Bytes::copy_from_slice(v),
                never_index: false,
            })
            .collect();
        let mut tr_block = BytesMut::new();
        enc.encode(&tr_fields, HpackEncodingPolicy::Standard, &mut tr_block);
        encode_wire_frame(
            frame_type::HEADERS,
            flags::END_HEADERS | flags::END_STREAM,
            stream_id,
            &tr_block,
            &mut out,
        );
    }

    sock.write_all(&out).await.unwrap();
    sock.flush().await.unwrap();
}

/// 1. End-to-end HTTPS HTTP/2 with ALPN `h2`, `Http2Profile::chrome()` wire fingerprint
/// verification (`SETTINGS` order, `WINDOW_UPDATE`, `m,a,s,p` pseudo-headers), gzip body,
/// trailers, and pooled connection reuse across two requests.
#[tokio::test]
async fn h2_https_alpn_chrome_profile_and_pool_reuse() {
    let cert = rcgen::generate_simple_self_signed(vec!["h2.local.test".into()]).unwrap();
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
    server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let accepted = Arc::new(AtomicUsize::new(0));
    let seen_settings = Arc::new(Mutex::new(Vec::<(u16, u32)>::new()));
    let seen_win_update = Arc::new(Mutex::new(None::<u32>));
    let seen_pseudo_order = Arc::new(Mutex::new(Vec::<String>::new()));

    let acc_c = accepted.clone();
    let set_c = seen_settings.clone();
    let win_c = seen_win_update.clone();
    let pso_c = seen_pseudo_order.clone();

    let srv = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        acc_c.fetch_add(1, Ordering::SeqCst);
        let mut tls = acceptor.accept(sock).await.unwrap();

        let mut preface = [0u8; 24];
        tls.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, CLIENT_PREFACE);

        // Send server initial SETTINGS.
        let mut srv_init = BytesMut::new();
        encode_settings(&[(0x3, 100)], &mut srv_init);
        tls.write_all(&srv_init).await.unwrap();
        tls.flush().await.unwrap();

        let mut rbuf = BytesMut::new();
        let mut hdec = HpackDecoder::new(65536);
        let mut henc = HpackEncoder::default();
        let mut served = 0usize;

        while served < 2 {
            let Some(frame) = read_h2_frame(&mut tls, &mut rbuf).await else {
                break;
            };
            match frame.header.frame_type {
                frame_type::SETTINGS if (frame.header.flags & flags::ACK) == 0 => {
                    *set_c.lock().await = decode_settings_entries(&frame.payload);
                    let mut ack = BytesMut::new();
                    encode_settings_ack(&mut ack);
                    tls.write_all(&ack).await.unwrap();
                    tls.flush().await.unwrap();
                }
                frame_type::WINDOW_UPDATE if frame.header.stream_id == 0 => {
                    let inc = u32::from_be_bytes([
                        frame.payload[0],
                        frame.payload[1],
                        frame.payload[2],
                        frame.payload[3],
                    ]) & 0x7fff_ffff;
                    *win_c.lock().await = Some(inc);
                }
                frame_type::HEADERS => {
                    let frag = extract_headers_fragment(&frame).unwrap();
                    let headers = hdec.decode(frag).unwrap();
                    if served == 0 {
                        let order: Vec<String> = headers
                            .iter()
                            .filter(|h| h.name.starts_with(b":"))
                            .map(|h| String::from_utf8_lossy(&h.name).into_owned())
                            .collect();
                        *pso_c.lock().await = order;
                    }
                    served += 1;
                    let json = format!(r#"{{"stream":{},"ok":true}}"#, frame.header.stream_id);
                    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
                    gz.write_all(json.as_bytes()).unwrap();
                    let compressed = gz.finish().unwrap();

                    write_h2_response(
                        &mut tls,
                        &mut henc,
                        frame.header.stream_id,
                        "200",
                        &[
                            (b"content-type", b"application/json"),
                            (b"content-encoding", b"gzip"),
                        ],
                        &compressed,
                        &[(b"x-trailer-check", b"present")],
                    )
                    .await;
                }
                _ => {}
            }
        }
    });

    let engine = HttpEngineBuilder::new().build().unwrap();
    let target = Target::https("h2.local.test", addr.port())
        .with_resolve_override(addr)
        .with_protocol(ProtocolPreference::Auto);

    let fp = ClientFingerprintProfile {
        name: "chrome".into(),
        tls: tls_profile_with_root_pem(cert_pem),
        http2: Http2Profile::chrome(),
        http3: Default::default(),
        default_header_order: Vec::new(),
    };
    let opts = RequestOptions {
        client_fingerprint: Some(fp),
        ..RequestOptions::default()
    };

    let r1 = engine
        .send(RequestPlan::new(target.clone(), WireRequest::get("/a")).with_options(opts.clone()))
        .await
        .unwrap();
    let r2 = engine
        .send(RequestPlan::new(target, WireRequest::get("/b")).with_options(opts))
        .await
        .unwrap();

    srv.await.unwrap();

    // Verify Chrome H2 fingerprint on the wire!
    assert_eq!(
        *seen_settings.lock().await,
        Http2Profile::chrome().initial_settings
    );
    assert_eq!(*seen_win_update.lock().await, Some(15_663_105));
    assert_eq!(
        *seen_pseudo_order.lock().await,
        vec![":method", ":authority", ":scheme", ":path"]
    );

    // Verify ALPN h2, pooling reuse, gzip decompression, trailers, and stream IDs 1 & 3.
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
    assert_eq!(r1.connection.protocol, Protocol::Http2);
    assert_eq!(r1.connection.stream_id, Some(1));
    assert!(!r1.connection.reused);
    assert_eq!(r2.connection.protocol, Protocol::Http2);
    assert_eq!(r2.connection.stream_id, Some(3));
    assert!(r2.connection.reused);
    assert_eq!(r1.connection.connection_id, r2.connection.connection_id);
    assert_eq!(
        r1.response.as_ref().unwrap().body_text_lossy(),
        r#"{"stream":1,"ok":true}"#
    );
    assert_eq!(
        r2.response.as_ref().unwrap().body_text_lossy(),
        r#"{"stream":3,"ok":true}"#
    );
    assert_eq!(r1.response.as_ref().unwrap().trailers.len(), 1);
    assert_eq!(
        &r1.response.as_ref().unwrap().trailers[0].name[..],
        b"x-trailer-check"
    );
    assert_eq!(r1.metrics.structure_hash, r2.metrics.structure_hash);
}

/// 2. Cleartext `h2c` pinned connection sending `WireRequest::RawFrames` (custom unknown frame
/// type `0xfe` + non-RFC uppercase HPACK header name).
#[tokio::test]
async fn h2c_pinned_raw_frames_and_non_rfc_headers() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let saw_custom_frame = Arc::new(Mutex::new(None::<Bytes>));
    let saw_upper_header = Arc::new(Mutex::new(false));
    let cf_c = saw_custom_frame.clone();
    let uh_c = saw_upper_header.clone();

    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut preface = [0u8; 24];
        sock.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, CLIENT_PREFACE);

        let mut rbuf = BytesMut::new();
        let mut hdec = HpackDecoder::new(65536);
        let mut henc = HpackEncoder::default();

        while let Some(frame) = read_h2_frame(&mut sock, &mut rbuf).await {
            match frame.header.frame_type {
                frame_type::SETTINGS if (frame.header.flags & flags::ACK) == 0 => {
                    let mut ack = BytesMut::new();
                    encode_settings_ack(&mut ack);
                    sock.write_all(&ack).await.unwrap();
                    sock.flush().await.unwrap();
                }
                0xfe => {
                    *cf_c.lock().await = Some(frame.payload);
                }
                frame_type::HEADERS => {
                    let frag = extract_headers_fragment(&frame).unwrap();
                    let headers = hdec.decode(frag).unwrap();
                    if headers.iter().any(|h| h.name.as_ref() == b"X-RAW-UPPER") {
                        *uh_c.lock().await = true;
                    }
                    write_h2_response(
                        &mut sock,
                        &mut henc,
                        frame.header.stream_id,
                        "200",
                        &[],
                        b"raw-ok",
                        &[],
                    )
                    .await;
                    break;
                }
                _ => {}
            }
        }
    });

    let engine = HttpEngineBuilder::new().build().unwrap();
    let target = Target::http("127.0.0.1", addr.port())
        .with_protocol(ProtocolPreference::Http2PriorKnowledge);

    let mut conn = engine
        .connect(&target, ConnectOptions::default())
        .await
        .unwrap();
    assert_eq!(conn.protocol(), Protocol::Http2);

    let raw_req = WireRequest::frames(vec![
        RawFrame {
            frame_type: 0xfe,
            flags: 0x00,
            stream_id: Some(0),
            payload: RawFramePayload::Opaque {
                bytes: Bytes::from_static(b"experimental"),
            },
        },
        RawFrame {
            frame_type: frame_type::HEADERS,
            flags: flags::END_HEADERS | flags::END_STREAM,
            stream_id: None, // auto-assigned stream 1
            payload: RawFramePayload::Headers {
                fields: vec![
                    HpackField { name: Bytes::from_static(b":method"), value: Bytes::from_static(b"GET"), never_index: false },
                    HpackField { name: Bytes::from_static(b":scheme"), value: Bytes::from_static(b"http"), never_index: false },
                    HpackField { name: Bytes::from_static(b":authority"), value: Bytes::from_static(b"127.0.0.1"), never_index: false },
                    HpackField { name: Bytes::from_static(b":path"), value: Bytes::from_static(b"/raw"), never_index: false },
                    HpackField { name: Bytes::from_static(b"X-RAW-UPPER"), value: Bytes::from_static(b"NonRFC"), never_index: false },
                ],
                encoding: HpackEncodingPolicy::LiteralWithoutIndexing,
            },
        },
    ]);

    let rec = conn
        .send(raw_req, RequestOptions::raw_capture())
        .await
        .unwrap();
    srv.await.unwrap();

    assert_eq!(rec.metrics.status_code, Some(200));
    assert_eq!(&rec.response.as_ref().unwrap().body[..], b"raw-ok");
    assert_eq!(
        *saw_custom_frame.lock().await,
        Some(Bytes::from_static(b"experimental"))
    );
    assert!(*saw_upper_header.lock().await);
}

/// 3. `SyncStrategy::Http2SinglePacket` across 20 multiplexed streams over 1 connection:
/// verifies warmup PING, staging of all 20 streams without END_STREAM before release(),
/// single-read atomic arrival of all 20 closing DATA(END_STREAM) frames, and out-of-order
/// response demultiplexing!
#[tokio::test]
async fn h2_single_packet_20_streams_atomic_release() {
    const N: usize = 20;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let ping_seen = Arc::new(AtomicUsize::new(0));
    let staged_headers = Arc::new(AtomicUsize::new(0));
    let completed_streams = Arc::new(AtomicUsize::new(0));
    let closing_burst_frames_in_first_read = Arc::new(AtomicUsize::new(0));
    let arrival_spread = Arc::new(Mutex::new(Duration::ZERO));

    let ping_c = ping_seen.clone();
    let staged_c = staged_headers.clone();
    let comp_c = completed_streams.clone();
    let burst_c = closing_burst_frames_in_first_read.clone();
    let spread_c = arrival_spread.clone();

    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut preface = [0u8; 24];
        sock.read_exact(&mut preface).await.unwrap();
        assert_eq!(&preface, CLIENT_PREFACE);

        let mut rbuf = BytesMut::new();
        let mut hdec = HpackDecoder::new(65536);
        let mut henc = HpackEncoder::default();
        let mut stream_bodies: HashMap<u32, Vec<u8>> = HashMap::new();
        let mut completion_times: Vec<(u32, Instant)> = Vec::with_capacity(N);

        loop {
            // Pull next chunk from TCP socket directly so we can inspect how many closing
            // DATA(END_STREAM) frames arrive together in one single TCP read!
            if rbuf.is_empty() || try_decode_wire_frame(&mut rbuf.clone()).is_none() {
                let mut tmp = [0u8; 16384];
                let n = sock.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                rbuf.extend_from_slice(&tmp[..n]);
            }

            let mut closing_in_this_read = 0usize;
            while let Some(frame) = try_decode_wire_frame(&mut rbuf) {
                match frame.header.frame_type {
                    frame_type::SETTINGS if (frame.header.flags & flags::ACK) == 0 => {
                        let mut ack = BytesMut::new();
                        encode_settings_ack(&mut ack);
                        sock.write_all(&ack).await.unwrap();
                        sock.flush().await.unwrap();
                    }
                    frame_type::PING if (frame.header.flags & flags::ACK) == 0 => {
                        ping_c.fetch_add(1, Ordering::SeqCst);
                        let mut opaque = [0u8; 8];
                        opaque.copy_from_slice(&frame.payload);
                        let mut ack = BytesMut::new();
                        encode_ping(opaque, true, &mut ack);
                        sock.write_all(&ack).await.unwrap();
                        sock.flush().await.unwrap();
                    }
                    frame_type::HEADERS => {
                        let frag = extract_headers_fragment(&frame).unwrap();
                        let _ = hdec.decode(frag).unwrap();
                        assert_eq!(
                            frame.header.flags & flags::END_STREAM,
                            0,
                            "staged HEADERS must NOT set END_STREAM"
                        );
                        stream_bodies.insert(frame.header.stream_id, Vec::new());
                        staged_c.fetch_add(1, Ordering::SeqCst);
                    }
                    frame_type::DATA => {
                        let data = extract_data_payload(&frame).unwrap();
                        stream_bodies
                            .entry(frame.header.stream_id)
                            .or_default()
                            .extend_from_slice(data);
                        if (frame.header.flags & flags::END_STREAM) != 0 {
                            closing_in_this_read += 1;
                            comp_c.fetch_add(1, Ordering::SeqCst);
                            completion_times.push((frame.header.stream_id, Instant::now()));
                        }
                    }
                    _ => {}
                }
            }

            if closing_in_this_read > 0 && burst_c.load(Ordering::SeqCst) == 0 {
                burst_c.store(closing_in_this_read, Ordering::SeqCst);
            }

            if completion_times.len() == N {
                let min_t = completion_times.iter().map(|(_, t)| *t).min().unwrap();
                let max_t = completion_times.iter().map(|(_, t)| *t).max().unwrap();
                *spread_c.lock().await = max_t.duration_since(min_t);

                // Reply in REVERSE stream order to prove true HTTP/2 demultiplexing!
                for (sid, _) in completion_times.iter().rev() {
                    let body = stream_bodies.get(sid).unwrap();
                    write_h2_response(&mut sock, &mut henc, *sid, "200", &[], body, &[]).await;
                }
                break;
            }
        }
    });

    let engine = HttpEngineBuilder::new().build().unwrap();
    let mut gate = engine.batch(SyncStrategy::Http2SinglePacket {
        warm_ping: true,
        use_tcp_cork: true,
        final_frame_split_bytes: 1,
    });

    for i in 0..N {
        let plan = RequestPlan::new(
            Target::http("127.0.0.1", addr.port())
                .with_protocol(ProtocolPreference::Http2PriorKnowledge),
            WireRequest::post(format!("/redeem/{i}")).with_body(format!(r#"{{"slot":{i}}}"#)),
        )
        .with_tag("slot", i.to_string());
        gate.queue(plan);
    }

    let prep = gate.prepare().await.unwrap();
    assert_eq!(prep.staged_count, N);

    // Give server a brief moment to finish reading all staged prefixes.
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(ping_seen.load(Ordering::SeqCst), 1);
    assert_eq!(staged_headers.load(Ordering::SeqCst), N);
    assert_eq!(
        completed_streams.load(Ordering::SeqCst),
        0,
        "no streams should finish before gate.release()"
    );

    let result = gate.release().await.unwrap();
    srv.await.unwrap();

    // All 20 closing frames were packed into ONE single write (20 * 10 bytes = 200 bytes << MTU)!
    assert_eq!(
        closing_burst_frames_in_first_read.load(Ordering::SeqCst),
        N,
        "expected all 20 closing DATA(END_STREAM) frames to arrive in a single TCP read"
    );
    assert_eq!(result.send_spread, Duration::ZERO);
    assert!(*arrival_spread.lock().await < Duration::from_millis(5));

    // Verify all 20 responses arrived on ONE connection and demultiplexed cleanly in original order.
    assert_eq!(result.exchanges.len(), N);
    let conn_id = result.exchanges[0].connection.connection_id;
    for (i, ex) in result.exchanges.iter().enumerate() {
        assert_eq!(ex.connection.connection_id, conn_id);
        assert_eq!(ex.connection.protocol, Protocol::Http2);
        assert_eq!(ex.metrics.status_code, Some(200));
        assert_eq!(
            ex.response.as_ref().unwrap().body_text_lossy(),
            format!(r#"{{"slot":{i}}}"#)
        );
    }
}
