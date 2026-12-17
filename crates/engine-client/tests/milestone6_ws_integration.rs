//! Milestone 6 WebSocket integration tests:
//! 1. RFC 6455 handshake, coalesced `101` + first frame leftover handling, subprotocol negotiation,
//!    fragmented message reassembly, and `auto_pong`.
//! 2. Raw non-RFC WebSocket frames (custom RSV bits, reserved opcodes, unmasked client frame) and
//!    synchronized multi-frame `send_burst` (single contiguous TCP write + `TCP_CORK`).
//! 3. `wss://` WebSocket upgrade over TLS + `ScopeGuardrail` enforcement.

use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use engine_client::{HttpEngine, HttpEngineBuilder};
use engine_core::{ConnectOptions, EngineError, SafetyClass, ScopeGuardrail, Target};
use engine_transport::tls_profile_with_root_pem;
use engine_ws::{
    compute_accept_key, encode_ws_frame, opcode, try_decode_ws_frame, WsConnectOptions, WsFrame,
};
use rustls::pki_types::PrivateKeyDer;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Mutex;
use tokio_rustls::TlsAcceptor;

async fn read_http_upgrade_key<S: AsyncRead + Unpin>(sock: &mut S) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    loop {
        let n = sock.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF during WS upgrade");
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf);
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("sec-websocket-key") {
                return v.trim().to_string();
            }
        }
    }
    panic!("missing Sec-WebSocket-Key in upgrade request:\n{text}");
}

async fn read_ws_frame_from<S: AsyncRead + Unpin>(
    sock: &mut S,
    buf: &mut BytesMut,
) -> Option<WsFrame> {
    loop {
        if let Some((frame, _)) = try_decode_ws_frame(buf, 4 * 1024 * 1024).unwrap() {
            return Some(frame);
        }
        let mut tmp = [0u8; 4096];
        let n = sock.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn write_server_frame<S: AsyncWrite + Unpin>(sock: &mut S, frame: &WsFrame) {
    let mut wire = BytesMut::new();
    encode_ws_frame(frame, &mut wire);
    sock.write_all(&wire).await.unwrap();
    sock.flush().await.unwrap();
}

/// 1. Coalesced `101` + welcome frame (leftover bytes), subprotocol negotiation,
///    `auto_pong`, and multi-frame fragmented message reassembly.
#[tokio::test]
async fn ws_handshake_leftover_coalescing_fragmentation_and_auto_pong() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let saw_pong = Arc::new(Mutex::new(Option::<Bytes>::None));
    let saw_pong_srv = saw_pong.clone();

    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let key = read_http_upgrade_key(&mut sock).await;
        let accept = compute_accept_key(&key);

        // Coalesce the 101 Switching Protocols response AND the first server WS frame into ONE write!
        let mut resp = BytesMut::from(
            format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\
                 Sec-WebSocket-Protocol: graphql-transport-ws\r\n\r\n"
            )
            .as_bytes(),
        );
        encode_ws_frame(
            &WsFrame::raw(true, 0, opcode::TEXT, false, Bytes::from_static(b"welcome-coalesced")),
            &mut resp,
        );
        sock.write_all(&resp).await.unwrap();
        sock.flush().await.unwrap();

        // Send a PING, then a 3-fragment TEXT message.
        write_server_frame(
            &mut sock,
            &WsFrame::raw(true, 0, opcode::PING, false, Bytes::from_static(b"hb-1")),
        )
        .await;
        write_server_frame(
            &mut sock,
            &WsFrame::raw(false, 0, opcode::TEXT, false, Bytes::from_static(b"part1-")),
        )
        .await;
        write_server_frame(
            &mut sock,
            &WsFrame::raw(false, 0, opcode::CONTINUATION, false, Bytes::from_static(b"part2-")),
        )
        .await;
        write_server_frame(
            &mut sock,
            &WsFrame::raw(true, 0, opcode::CONTINUATION, false, Bytes::from_static(b"part3")),
        )
        .await;

        // Read client's auto-pong and close frame.
        let mut rbuf = BytesMut::new();
        while let Some(f) = read_ws_frame_from(&mut sock, &mut rbuf).await {
            if f.opcode == opcode::PONG {
                *saw_pong_srv.lock().await = Some(f.payload);
            } else if f.opcode == opcode::CLOSE {
                break;
            }
        }
    });

    let engine = HttpEngineBuilder::new().build().unwrap();
    let target = Target::http("127.0.0.1", addr.port());
    let ws_opts = WsConnectOptions {
        subprotocols: vec!["graphql-transport-ws".into()],
        auto_pong: true,
        ..Default::default()
    };

    let mut ws = engine
        .connect_ws(&target, "/ws/graphql", ws_opts, ConnectOptions::default())
        .await
        .expect("WS connect failed");

    assert_eq!(ws.handshake().status_code, 101);
    assert_eq!(
        ws.handshake().negotiated_subprotocol.as_deref(),
        Some("graphql-transport-ws")
    );

    // 1) Coalesced welcome frame must be recovered from `upgraded.leftover`!
    let welcome = ws
        .recv_frame(Duration::from_secs(2))
        .await
        .unwrap()
        .expect("missing coalesced welcome frame");
    assert_eq!(welcome.frame.payload_text_lossy(), "welcome-coalesced");

    // 2) Next frame is PING (auto_pong replies automatically).
    let ping = ws
        .recv_frame(Duration::from_secs(2))
        .await
        .unwrap()
        .expect("missing ping frame");
    assert_eq!(ping.frame.opcode, opcode::PING);

    // 3) Reassemble 3-fragment message into one complete WsMessage!
    let msg = ws
        .recv_message(Duration::from_secs(2))
        .await
        .unwrap()
        .expect("missing fragmented message");
    assert_eq!(msg.opcode, opcode::TEXT);
    assert_eq!(msg.frame_count, 3);
    assert_eq!(msg.text_lossy(), "part1-part2-part3");

    ws.close(1000, "done").await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(*saw_pong.lock().await, Some(Bytes::from_static(b"hb-1")));
}

/// 2. Raw non-RFC frames (RSV bits, reserved opcode, unmasked client frame) + synchronized
///    10-frame `send_burst`.
#[tokio::test]
async fn ws_raw_frames_non_rfc_rsv_unmasked_and_synchronized_burst() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let received = Arc::new(Mutex::new(Vec::<WsFrame>::new()));
    let recv_srv = received.clone();

    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let key = read_http_upgrade_key(&mut sock).await;
        let accept = compute_accept_key(&key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
        sock.flush().await.unwrap();

        let mut rbuf = BytesMut::new();
        while let Some(f) = read_ws_frame_from(&mut sock, &mut rbuf).await {
            let is_close = f.opcode == opcode::CLOSE;
            recv_srv.lock().await.push(f);
            if is_close {
                break;
            }
        }
    });

    let engine = HttpEngineBuilder::new().build().unwrap();
    let target = Target::http("127.0.0.1", addr.port());
    let mut ws = engine
        .connect_ws(&target, "/ws/raw", WsConnectOptions::default(), ConnectOptions::default())
        .await
        .unwrap();

    // Send a deliberately non-RFC frame (FIN=false, RSV=0b101, reserved opcode=0x5, unmasked).
    let non_rfc = WsFrame::raw(false, 0b101, 0x5, false, Bytes::from_static(b"weird-ws-frame"));
    ws.send_frame(non_rfc.clone()).await.unwrap();

    // Send a 10-frame synchronized burst in one contiguous write (with TCP_CORK).
    let burst: Vec<WsFrame> = (0..10)
        .map(|i| WsFrame::text(format!(r#"{{"burst":{i}}}"#)))
        .collect();
    let recs = ws.send_burst(&burst, true).await.unwrap();
    assert_eq!(recs.len(), 10);

    ws.close(1000, "bye").await.unwrap();
    tokio::time::sleep(Duration::from_millis(30)).await;

    let frames = received.lock().await;
    assert_eq!(frames.len(), 12); // 1 non-RFC + 10 burst + 1 close
    assert_eq!(frames[0], non_rfc);
    for i in 0..10 {
        assert_eq!(frames[1 + i].opcode, opcode::TEXT);
        assert_eq!(
            frames[1 + i].payload_text_lossy(),
            format!(r#"{{"burst":{i}}}"#)
        );
    }
    assert_eq!(frames[11].parse_close_payload(), Some((1000, "bye".into())));
}

/// 3. `wss://` WebSocket upgrade over TLS + `ScopeGuardrail` enforcement.
#[tokio::test]
async fn ws_over_tls_and_scope_guardrail() {
    let cert = rcgen::generate_simple_self_signed(vec!["ws.local.test".into()]).unwrap();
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
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let mut tls = acceptor.accept(sock).await.unwrap();
        let key = read_http_upgrade_key(&mut tls).await;
        let accept = compute_accept_key(&key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        tls.write_all(resp.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();

        let mut rbuf = BytesMut::new();
        if let Some(f) = read_ws_frame_from(&mut tls, &mut rbuf).await {
            let reply = format!("tls-echo:{}", f.payload_text_lossy());
            write_server_frame(
                &mut tls,
                &WsFrame::raw(true, 0, opcode::TEXT, false, Bytes::from(reply)),
            )
            .await;
        }
    });

    let scope = ScopeGuardrail::new(
        &[r"^https://ws\.local\.test:\d+/ws/".into()],
        &[],
        SafetyClass::Safe,
    )
    .unwrap();
    let engine = HttpEngineBuilder::new()
        .with_scope_guardrail(scope)
        .build()
        .unwrap();

    // Out-of-scope WS URL must be blocked locally before dialing!
    let blocked = engine
        .connect_ws(
            &Target::https("evil.local.test", addr.port()),
            "/ws/chat",
            WsConnectOptions::default(),
            ConnectOptions::default(),
        )
        .await;
    assert!(matches!(blocked, Err(EngineError::ScopeBlocked { .. })));

    // In-scope wss:// upgrade succeeds over TLS!
    let target = Target::https("ws.local.test", addr.port()).with_resolve_override(addr);
    let mut ws = engine
        .connect_ws(
            &target,
            "/ws/echo",
            WsConnectOptions::default(),
            ConnectOptions {
                tls_profile: Some(tls_profile_with_root_pem(cert_pem)),
                ..Default::default()
            },
        )
        .await
        .expect("wss:// connect failed");

    ws.send_text("secure-hello").await.unwrap();
    let reply = ws
        .recv_frame(Duration::from_secs(2))
        .await
        .unwrap()
        .expect("missing TLS WS echo");
    assert_eq!(reply.frame.payload_text_lossy(), "tls-echo:secure-hello");
}
