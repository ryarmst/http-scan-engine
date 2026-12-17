//! Pure-Rust QUIC + sans-IO HTTP/3 connection built on `quinn` + `rustls`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use chrono::Utc;
use engine_core::{
    compute_structure_hash, hash_header_names, normalize_content_type, BodyCollector,
    ConnectOptions, EngineError, ExchangeMetrics, HpackEncodingPolicy, HpackField, Http3Profile,
    ParseAnomaly, Protocol, RawFramePayload, RawHeader, RequestOptions, SentRequest, Target,
    TimingReport, TlsMetadata, TlsProfile, WireRequest, WireResponse,
};
use engine_transport::{build_rustls_client_config, mono_now_ns};
use quinn::crypto::rustls::QuicClientConfig;
use rustls::pki_types::CertificateDer;
use sha2::{Digest, Sha256};
use tokio::sync::{Barrier, Mutex};

use crate::frame::{
    decode_h3_settings, encode_h3_frame, encode_h3_settings, frame_type, read_h3_frame_async,
    stream_type,
};
use crate::qpack::{decode_qpack_fields, encode_qpack_fields};
use crate::varint::{encode_varint, read_varint_async};

const DEFAULT_MAX_H3_FRAME_BYTES: usize = 16 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Default)]
pub struct H3ConnTimings {
    pub queue_wait: Duration,
    pub dns: Option<Duration>,
    pub quic_handshake: Option<Duration>,
}

pub struct H3ConnectedMeta {
    pub local_addr: Option<SocketAddr>,
    pub remote_addr: Option<SocketAddr>,
    pub tls: TlsMetadata,
    pub dns_duration: Option<Duration>,
    pub quic_handshake_duration: Duration,
}

pub struct H3ExchangeOutput {
    pub sent_request: SentRequest,
    pub response: WireResponse,
    pub metrics: ExchangeMetrics,
    pub stream_id: u64,
}

pub struct StagedH3Stream {
    pub stream_id: u64,
    pub req: WireRequest,
    pub opts: RequestOptions,
    pub prefix_wire: Bytes,
    pub final_frame: Bytes,
    pub write_started_mono_ns: u64,
    pub req_body_len: u64,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

/// Live QUIC + HTTP/3 client connection holding critical unidirectional streams alive
/// and supporting concurrent bidirectional requests, coalesced bursts, and QUIC DATAGRAMs.
#[derive(Clone)]
pub struct QuinnH3Connection {
    inner: Arc<H3ConnInner>,
}

struct H3ConnInner {
    endpoint: quinn::Endpoint,
    connection: quinn::Connection,
    /// Critical H3 unidirectional streams must remain open for the lifetime of the connection.
    _critical_streams: Mutex<Vec<quinn::SendStream>>,
    goaway_received: Arc<AtomicBool>,
    server_settings: Arc<Mutex<Vec<(u64, u64)>>>,
}

impl QuinnH3Connection {
    /// Dial a QUIC connection, perform TLS 1.3 + ALPN `h3` handshake, and open HTTP/3
    /// control + QPACK unidirectional streams.
    pub async fn connect(
        target: &Target,
        opts: &ConnectOptions,
    ) -> Result<(Self, H3ConnectedMeta), EngineError> {
        let (peer_addr, dns_duration) = resolve_udp_target(target, opts.timeouts.connect).await?;

        let tls_profile = opts.tls_profile.clone().unwrap_or_default();
        let h3_profile = opts.http3_profile.clone().unwrap_or_default();
        let client_cfg = build_quinn_client_config(&tls_profile, &h3_profile)?;

        let bind_addr = opts.socket_opts.local_bind_addr.unwrap_or_else(|| {
            if peer_addr.is_ipv6() {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            }
        });

        let mut endpoint = quinn::Endpoint::client(bind_addr)
            .map_err(|e| EngineError::Transport(format!("QUIC UDP bind({bind_addr}) failed: {e}")))?;
        endpoint.set_default_client_config(client_cfg);

        let sni = target.effective_sni();
        let hs_start = Instant::now();
        let connecting = endpoint
            .connect(peer_addr, sni)
            .map_err(|e| EngineError::Transport(format!("QUIC connect init failed: {e}")))?;
        let connection = tokio::time::timeout(opts.timeouts.tls_handshake, connecting)
            .await
            .map_err(|_| EngineError::Timeout {
                stage: "quic_handshake",
                detail: format!("QUIC/TLS handshake timed out for '{sni}' ({peer_addr})"),
            })?
            .map_err(|e| EngineError::Tls(format!("QUIC/TLS handshake failed for '{sni}': {e}")))?;
        let quic_handshake_duration = hs_start.elapsed();

        let peer_cert_sha256 = extract_peer_cert_hashes(&connection);
        let negotiated_alpn = connection
            .handshake_data()
            .and_then(|d| {
                d.downcast::<quinn::crypto::rustls::HandshakeData>()
                    .ok()
                    .and_then(|hd| hd.protocol)
                    .map(|p| String::from_utf8_lossy(&p).into_owned())
            })
            .or_else(|| Some("h3".into()));

        // Open mandatory HTTP/3 control stream (type 0x00) + initial SETTINGS frame.
        let mut ctrl = connection
            .open_uni()
            .await
            .map_err(|e| EngineError::Transport(format!("open H3 control stream failed: {e}")))?;
        let mut ctrl_init = BytesMut::new();
        encode_varint(stream_type::CONTROL, &mut ctrl_init)?;
        let settings_frame =
            encode_h3_settings(&h3_profile.initial_settings, h3_profile.send_grease_setting)?;
        ctrl_init.extend_from_slice(&settings_frame);
        ctrl.write_all(&ctrl_init)
            .await
            .map_err(|e| EngineError::Transport(format!("write H3 SETTINGS failed: {e}")))?;

        // Open QPACK encoder (0x02) & decoder (0x03) unidirectional streams and keep open.
        let mut qenc = connection
            .open_uni()
            .await
            .map_err(|e| EngineError::Transport(format!("open QPACK encoder stream failed: {e}")))?;
        let mut enc_hdr = BytesMut::new();
        encode_varint(stream_type::QPACK_ENCODER, &mut enc_hdr)?;
        qenc.write_all(&enc_hdr)
            .await
            .map_err(|e| EngineError::Transport(format!("write QPACK encoder stream id: {e}")))?;

        let mut qdec = connection
            .open_uni()
            .await
            .map_err(|e| EngineError::Transport(format!("open QPACK decoder stream failed: {e}")))?;
        let mut dec_hdr = BytesMut::new();
        encode_varint(stream_type::QPACK_DECODER, &mut dec_hdr)?;
        qdec.write_all(&dec_hdr)
            .await
            .map_err(|e| EngineError::Transport(format!("write QPACK decoder stream id: {e}")))?;

        let goaway_received = Arc::new(AtomicBool::new(false));
        let server_settings = Arc::new(Mutex::new(Vec::new()));
        spawn_server_uni_reader(
            connection.clone(),
            goaway_received.clone(),
            server_settings.clone(),
        );

        let local_addr = endpoint.local_addr().ok();
        let remote_addr = Some(connection.remote_address());

        let conn = Self {
            inner: Arc::new(H3ConnInner {
                endpoint,
                connection,
                _critical_streams: Mutex::new(vec![ctrl, qenc, qdec]),
                goaway_received,
                server_settings,
            }),
        };

        let meta = H3ConnectedMeta {
            local_addr,
            remote_addr,
            tls: TlsMetadata {
                version: Some("TLSv1_3".into()),
                cipher_suite: None,
                alpn: negotiated_alpn,
                sni: Some(sni.to_string()),
                peer_cert_sha256,
            },
            dns_duration,
            quic_handshake_duration,
        };

        Ok((conn, meta))
    }

    pub fn is_healthy(&self) -> bool {
        !self.inner.goaway_received.load(Ordering::Relaxed)
            && self.inner.connection.close_reason().is_none()
    }

    pub async fn server_settings(&self) -> Vec<(u64, u64)> {
        self.inner.server_settings.lock().await.clone()
    }

    /// Send an RFC 9221 QUIC DATAGRAM on this connection.
    pub fn send_datagram(&self, payload: Bytes) -> Result<(), EngineError> {
        self.inner
            .connection
            .send_datagram(payload)
            .map_err(|e| EngineError::Transport(format!("QUIC send_datagram failed: {e}")))
    }

    /// Receive the next incoming RFC 9221 QUIC DATAGRAM from the peer.
    pub async fn read_datagram(&self, timeout: Duration) -> Result<Bytes, EngineError> {
        tokio::time::timeout(timeout, self.inner.connection.read_datagram())
            .await
            .map_err(|_| EngineError::Timeout {
                stage: "read_datagram",
                detail: "QUIC read_datagram timed out".into(),
            })?
            .map_err(|e| EngineError::Transport(format!("QUIC read_datagram failed: {e}")))
    }

    /// Close the QUIC connection gracefully.
    pub fn close(&self) {
        self.inner
            .connection
            .close(quinn::VarInt::from_u32(0x100), b"H3_NO_ERROR");
        self.inner.endpoint.close(quinn::VarInt::from_u32(0x100), b"");
    }

    /// Send a single HTTP/3 request over a fresh bidirectional QUIC stream and read the full response.
    pub async fn send_request(
        &self,
        req: &WireRequest,
        target: &Target,
        opts: &RequestOptions,
        connection_reused: bool,
        conn_timings: H3ConnTimings,
    ) -> Result<H3ExchangeOutput, EngineError> {
        let started_utc = Utc::now();
        let exchange_start = Instant::now();
        let (wire, req_body_len) = encode_h3_request(req, target)?;

        let fut = async {
            let (mut send, recv) = self
                .inner
                .connection
                .open_bi()
                .await
                .map_err(|e| EngineError::ConnectionClosed(format!("QUIC open_bi failed: {e}")))?;
            let stream_id = u64::from(send.id());

            let write_started_mono_ns = mono_now_ns();
            send.write_all(&wire)
                .await
                .map_err(|e| EngineError::Transport(format!("H3 stream write failed: {e}")))?;
            send.finish()
                .map_err(|e| EngineError::Transport(format!("H3 stream finish failed: {e}")))?;
            let last_byte_sent_mono_ns = mono_now_ns();

            read_h3_response(
                recv,
                stream_id,
                req,
                &wire,
                req_body_len,
                opts,
                connection_reused,
                started_utc,
                exchange_start,
                write_started_mono_ns,
                last_byte_sent_mono_ns,
                conn_timings,
            )
            .await
        };

        tokio::time::timeout(opts.timeouts.total, fut)
            .await
            .map_err(|_| EngineError::Timeout {
                stage: "total",
                detail: "HTTP/3 exchange exceeded total timeout".into(),
            })?
    }

    /// Stage `K` HTTP/3 requests on separate QUIC bidirectional streams of this shared connection,
    /// sending `HEADERS` + body prefix and withholding each stream's final `DATA` frame + `FIN`
    /// for synchronized coalesced burst release (`SyncStrategy::Http3Burst`).
    pub async fn stage_burst(
        &self,
        items: &[(WireRequest, Target, RequestOptions)],
    ) -> Result<Vec<StagedH3Stream>, EngineError> {
        let mut staged = Vec::with_capacity(items.len());
        for (req, target, opts) in items {
            let (prefix_wire, final_frame, req_body_len) = encode_staged_h3_request(req, target)?;
            let (mut send, recv) = self
                .inner
                .connection
                .open_bi()
                .await
                .map_err(|e| EngineError::ConnectionClosed(format!("QUIC open_bi failed: {e}")))?;
            let stream_id = u64::from(send.id());
            let write_started_mono_ns = mono_now_ns();
            if !prefix_wire.is_empty() {
                send.write_all(&prefix_wire).await.map_err(|e| {
                    EngineError::Transport(format!("H3 burst stage write failed: {e}"))
                })?;
            }
            staged.push(StagedH3Stream {
                stream_id,
                req: req.clone(),
                opts: opts.clone(),
                prefix_wire,
                final_frame,
                write_started_mono_ns,
                req_body_len,
                send,
                recv,
            });
        }
        Ok(staged)
    }

    /// Release all staged HTTP/3 streams simultaneously across a barrier so their closing
    /// frames + QUIC `FIN` flags coalesce tightly on the wire, then collect all responses.
    pub async fn release_burst(
        &self,
        staged: Vec<StagedH3Stream>,
        conn_timings: H3ConnTimings,
    ) -> Vec<Result<H3ExchangeOutput, EngineError>> {
        let count = staged.len();
        if count == 0 {
            return Vec::new();
        }
        let barrier = Arc::new(Barrier::new(count));
        let mut handles = Vec::with_capacity(count);

        for (idx, mut item) in staged.into_iter().enumerate() {
            let b = barrier.clone();
            handles.push(tokio::spawn(async move {
                b.wait().await;
                let started_utc = Utc::now();
                let exchange_start = Instant::now();

                if !item.final_frame.is_empty() {
                    item.send.write_all(&item.final_frame).await.map_err(|e| {
                        EngineError::Transport(format!("H3 burst release write failed: {e}"))
                    })?;
                }
                item.send.finish().map_err(|e| {
                    EngineError::Transport(format!("H3 burst release finish failed: {e}"))
                })?;
                let last_byte_sent_mono_ns = mono_now_ns();

                let mut full_wire =
                    BytesMut::with_capacity(item.prefix_wire.len() + item.final_frame.len());
                full_wire.extend_from_slice(&item.prefix_wire);
                full_wire.extend_from_slice(&item.final_frame);
                let full_wire = full_wire.freeze();

                let ct = if idx == 0 {
                    conn_timings
                } else {
                    H3ConnTimings::default()
                };

                tokio::time::timeout(
                    item.opts.timeouts.total,
                    read_h3_response(
                        item.recv,
                        item.stream_id,
                        &item.req,
                        &full_wire,
                        item.req_body_len,
                        &item.opts,
                        idx > 0,
                        started_utc,
                        exchange_start,
                        item.write_started_mono_ns,
                        last_byte_sent_mono_ns,
                        ct,
                    ),
                )
                .await
                .map_err(|_| EngineError::Timeout {
                    stage: "total",
                    detail: "HTTP/3 burst stream exceeded total timeout".into(),
                })?
            }));
        }

        let mut results = Vec::with_capacity(count);
        for h in handles {
            match h.await {
                Ok(res) => results.push(res),
                Err(e) => results.push(Err(EngineError::Transport(format!(
                    "H3 burst task join error: {e}"
                )))),
            }
        }
        results
    }
}

fn spawn_server_uni_reader(
    conn: quinn::Connection,
    goaway_received: Arc<AtomicBool>,
    server_settings: Arc<Mutex<Vec<(u64, u64)>>>,
) {
    tokio::spawn(async move {
        while let Ok(mut recv) = conn.accept_uni().await {
            let ga = goaway_received.clone();
            let ss = server_settings.clone();
            tokio::spawn(async move {
                let Ok(Some(stype)) = read_varint_async(&mut recv).await else {
                    return;
                };
                if stype == stream_type::CONTROL {
                    while let Ok(Some(frame)) =
                        read_h3_frame_async(&mut recv, DEFAULT_MAX_H3_FRAME_BYTES).await
                    {
                        match frame.frame_type {
                            frame_type::SETTINGS => {
                                if let Ok(entries) = decode_h3_settings(&frame.payload) {
                                    *ss.lock().await = entries;
                                }
                            }
                            frame_type::GOAWAY => {
                                ga.store(true, Ordering::Relaxed);
                            }
                            _ => {}
                        }
                    }
                }
            });
        }
    });
}

fn build_quinn_client_config(
    tls_profile: &TlsProfile,
    h3_profile: &Http3Profile,
) -> Result<quinn::ClientConfig, EngineError> {
    let mut effective_profile = tls_profile.clone();
    if effective_profile.alpn_protocols.is_none() {
        effective_profile.alpn_protocols = Some(vec![b"h3".to_vec()]);
    }
    let rustls_cfg = build_rustls_client_config(&[b"h3".to_vec()], &effective_profile)?;
    let quic_crypto = QuicClientConfig::try_from(rustls_cfg)
        .map_err(|e| EngineError::Tls(format!("QUIC TLS config error: {e}")))?;

    let mut transport = quinn::TransportConfig::default();
    if h3_profile.enable_datagrams {
        transport.datagram_receive_buffer_size(Some(65536));
        transport.datagram_send_buffer_size(65536);
    }
    transport.keep_alive_interval(Some(Duration::from_secs(15)));

    let mut client_cfg = quinn::ClientConfig::new(Arc::new(quic_crypto));
    client_cfg.transport_config(Arc::new(transport));
    Ok(client_cfg)
}

async fn resolve_udp_target(
    target: &Target,
    timeout: Duration,
) -> Result<(SocketAddr, Option<Duration>), EngineError> {
    if let Some(addr) = target.resolve_override {
        return Ok((addr, None));
    }
    let start = Instant::now();
    let host_port = format!("{}:{}", target.host, target.port);
    let mut addrs = tokio::time::timeout(timeout, tokio::net::lookup_host(host_port))
        .await
        .map_err(|_| EngineError::Timeout {
            stage: "dns",
            detail: format!("DNS resolution timed out for '{}'", target.host),
        })?
        .map_err(|e| EngineError::Transport(format!("DNS resolution failed for '{}': {e}", target.host)))?;
    let addr = addrs
        .next()
        .ok_or_else(|| EngineError::Transport(format!("no addresses resolved for '{}'", target.host)))?;
    Ok((addr, Some(start.elapsed())))
}

fn extract_peer_cert_hashes(conn: &quinn::Connection) -> Vec<String> {
    let Some(id) = conn.peer_identity() else {
        return Vec::new();
    };
    let Ok(certs) = id.downcast::<Vec<CertificateDer<'static>>>() else {
        return Vec::new();
    };
    certs
        .iter()
        .map(|c| {
            let d = Sha256::digest(c.as_ref());
            d.iter().map(|b| format!("{b:02x}")).collect::<String>()
        })
        .collect()
}

fn build_h3_fields(req: &WireRequest, target: &Target) -> Result<(Vec<HpackField>, Bytes), EngineError> {
    match req {
        WireRequest::Structured {
            method,
            target: path,
            headers,
            body,
            fixups,
            ..
        } => {
            let authority = target.host_header_value();
            let mut fields = Vec::with_capacity(headers.len() + 4);
            fields.push(HpackField {
                name: Bytes::from_static(b":method"),
                value: method.clone(),
                never_index: false,
            });
            fields.push(HpackField {
                name: Bytes::from_static(b":scheme"),
                value: Bytes::from_static(b"https"),
                never_index: false,
            });
            fields.push(HpackField {
                name: Bytes::from_static(b":authority"),
                value: Bytes::from(authority),
                never_index: false,
            });
            fields.push(HpackField {
                name: Bytes::from_static(b":path"),
                value: if path.is_empty() {
                    Bytes::from_static(b"/")
                } else {
                    path.clone()
                },
                never_index: false,
            });

            let mut has_cl = false;
            for h in headers {
                if fixups.h2_lowercase_headers
                    && (h.name_eq_ignore_ascii_case(b"connection")
                        || h.name_eq_ignore_ascii_case(b"keep-alive")
                        || h.name_eq_ignore_ascii_case(b"transfer-encoding")
                        || h.name_eq_ignore_ascii_case(b"upgrade")
                        || h.name_eq_ignore_ascii_case(b"host"))
                {
                    continue;
                }
                if h.name_eq_ignore_ascii_case(b"content-length") {
                    has_cl = true;
                }
                let name = if fixups.h2_lowercase_headers {
                    Bytes::from(
                        h.name
                            .iter()
                            .map(|b| b.to_ascii_lowercase())
                            .collect::<Vec<u8>>(),
                    )
                } else {
                    h.name.clone()
                };
                fields.push(HpackField {
                    name,
                    value: h.value.clone(),
                    never_index: false,
                });
            }

            if fixups.update_content_length && !body.is_empty() && !has_cl {
                fields.push(HpackField {
                    name: Bytes::from_static(b"content-length"),
                    value: Bytes::from(body.len().to_string()),
                    never_index: false,
                });
            }

            Ok((fields, body.clone()))
        }
        _ => Err(EngineError::Serialization(
            "build_h3_fields requires WireRequest::Structured".into(),
        )),
    }
}

fn encode_h3_request(req: &WireRequest, target: &Target) -> Result<(Bytes, u64), EngineError> {
    let mut wire = BytesMut::new();
    match req {
        WireRequest::Structured { .. } => {
            let (fields, body) = build_h3_fields(req, target)?;
            let mut qpack_buf = BytesMut::new();
            encode_qpack_fields(&fields, HpackEncodingPolicy::Standard, &mut qpack_buf);
            encode_h3_frame(frame_type::HEADERS, &qpack_buf, &mut wire)?;
            if !body.is_empty() {
                encode_h3_frame(frame_type::DATA, &body, &mut wire)?;
            }
            Ok((wire.freeze(), body.len() as u64))
        }
        WireRequest::RawFrames { frames } => {
            let mut body_len = 0u64;
            for f in frames {
                match &f.payload {
                    RawFramePayload::Opaque { bytes } => {
                        if f.frame_type == 0 {
                            body_len += bytes.len() as u64;
                        }
                        encode_h3_frame(f.frame_type as u64, bytes, &mut wire)?;
                    }
                    RawFramePayload::Data { bytes } => {
                        body_len += bytes.len() as u64;
                        encode_h3_frame(frame_type::DATA, bytes, &mut wire)?;
                    }
                    RawFramePayload::Headers { fields, encoding } => {
                        let mut qbuf = BytesMut::new();
                        encode_qpack_fields(fields, *encoding, &mut qbuf);
                        encode_h3_frame(frame_type::HEADERS, &qbuf, &mut wire)?;
                    }
                    RawFramePayload::Settings { entries } => {
                        let mapped: Vec<(u64, u64)> =
                            entries.iter().map(|&(k, v)| (k as u64, v as u64)).collect();
                        let s = encode_h3_settings(&mapped, false)?;
                        wire.extend_from_slice(&s);
                    }
                    RawFramePayload::GoAway { last_stream_id, .. } => {
                        let mut payload = BytesMut::new();
                        encode_varint(*last_stream_id as u64, &mut payload)?;
                        encode_h3_frame(frame_type::GOAWAY, &payload, &mut wire)?;
                    }
                    _ => {
                        encode_h3_frame(f.frame_type as u64, &[], &mut wire)?;
                    }
                }
            }
            Ok((wire.freeze(), body_len))
        }
        WireRequest::RawBytes { bytes } => Ok((bytes.clone(), bytes.len() as u64)),
    }
}

fn encode_staged_h3_request(
    req: &WireRequest,
    target: &Target,
) -> Result<(Bytes, Bytes, u64), EngineError> {
    match req {
        WireRequest::Structured { .. } => {
            let (fields, body) = build_h3_fields(req, target)?;
            let mut prefix = BytesMut::new();
            let mut qpack_buf = BytesMut::new();
            encode_qpack_fields(&fields, HpackEncodingPolicy::Standard, &mut qpack_buf);
            encode_h3_frame(frame_type::HEADERS, &qpack_buf, &mut prefix)?;

            let mut final_frame = BytesMut::new();
            if body.len() > 1 {
                encode_h3_frame(frame_type::DATA, &body[..body.len() - 1], &mut prefix)?;
                encode_h3_frame(frame_type::DATA, &body[body.len() - 1..], &mut final_frame)?;
            } else if body.len() == 1 {
                encode_h3_frame(frame_type::DATA, &body, &mut final_frame)?;
            }
            // If body is empty, prefix already delivered HEADERS; release() calls send.finish()!
            Ok((prefix.freeze(), final_frame.freeze(), body.len() as u64))
        }
        _ => {
            let (full, len) = encode_h3_request(req, target)?;
            if full.len() > 1 {
                Ok((full.slice(..full.len() - 1), full.slice(full.len() - 1..), len))
            } else {
                Ok((Bytes::new(), full, len))
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn read_h3_response(
    mut recv: quinn::RecvStream,
    stream_id: u64,
    req: &WireRequest,
    wire_sent: &Bytes,
    req_body_len: u64,
    opts: &RequestOptions,
    connection_reused: bool,
    started_utc: chrono::DateTime<Utc>,
    exchange_start: Instant,
    write_started_mono_ns: u64,
    last_byte_sent_mono_ns: u64,
    conn_timings: H3ConnTimings,
) -> Result<H3ExchangeOutput, EngineError> {
    let sent_request = SentRequest::from_wire(req.clone(), wire_sent, opts.capture_raw_wire);
    let mut raw_wire_capture = opts.capture_raw_wire.then(BytesMut::new);

    let mut status_code: Option<u16> = None;
    let mut headers: Vec<RawHeader> = Vec::new();
    let mut trailers: Vec<RawHeader> = Vec::new();
    let mut anomalies: Vec<ParseAnomaly> = Vec::new();
    let mut response_header_bytes = 0u64;
    let mut first_byte_recv_mono_ns: Option<u64> = None;
    let mut headers_done_mono_ns: Option<u64> = None;

    let mut collector: Option<BodyCollector> = None;

    while let Some(frame) =
        tokio::time::timeout(opts.timeouts.read, read_h3_frame_async(&mut recv, DEFAULT_MAX_H3_FRAME_BYTES))
            .await
            .map_err(|_| EngineError::Timeout {
                stage: "read",
                detail: "HTTP/3 response read timed out".into(),
            })??
    {
        if first_byte_recv_mono_ns.is_none() {
            first_byte_recv_mono_ns = Some(mono_now_ns());
        }
        if let Some(cap) = &mut raw_wire_capture {
            let _ = encode_h3_frame(frame.frame_type, &frame.payload, cap);
        }

        match frame.frame_type {
            frame_type::HEADERS => {
                let decoded = decode_qpack_fields(&frame.payload)?;
                if status_code.is_none() {
                    let mut parsed_status = None;
                    let mut parsed_headers = Vec::new();
                    for (k, v) in decoded {
                        if k.as_ref() == b":status" {
                            if let Ok(s) = std::str::from_utf8(&v) {
                                if let Ok(code) = s.parse::<u16>() {
                                    parsed_status = Some(code);
                                }
                            }
                        } else {
                            parsed_headers.push(RawHeader { name: k, value: v });
                        }
                    }
                    response_header_bytes += frame.payload.len() as u64;

                    // Skip interim 1xx responses (e.g. 103 Early Hints, 100 Continue).
                    if matches!(parsed_status, Some(100) | Some(102..=199)) {
                        continue;
                    }

                    status_code = parsed_status;
                    headers = parsed_headers;
                    headers_done_mono_ns = Some(mono_now_ns());

                    let ce = headers
                        .iter()
                        .find(|h| h.name_eq_ignore_ascii_case(b"content-encoding"))
                        .map(|h| h.value_str_lossy().trim().to_ascii_lowercase());
                    let max_stored = opts.max_response_body_bytes.unwrap_or(256 * 1024);
                    let max_decoded = opts.max_decoded_body_bytes.unwrap_or(16 * 1024 * 1024);
                    collector = Some(BodyCollector::new(ce, max_stored, max_decoded));
                } else {
                    for (k, v) in decoded {
                        trailers.push(RawHeader { name: k, value: v });
                    }
                }
            }
            frame_type::DATA => {
                let max_stored = opts.max_response_body_bytes.unwrap_or(256 * 1024);
                let max_decoded = opts.max_decoded_body_bytes.unwrap_or(16 * 1024 * 1024);
                let col = collector
                    .get_or_insert_with(|| BodyCollector::new(None, max_stored, max_decoded));
                col.push_wire_chunk(&frame.payload);
            }
            _ => {
                // RFC 9114 Section 9: unknown/GREASE frames MUST be ignored.
            }
        }
    }

    let completed_mono_ns = mono_now_ns();
    let max_stored = opts.max_response_body_bytes.unwrap_or(256 * 1024);
    let max_decoded = opts.max_decoded_body_bytes.unwrap_or(16 * 1024 * 1024);
    let collected = collector
        .unwrap_or_else(|| BodyCollector::new(None, max_stored, max_decoded))
        .finalize();
    anomalies.extend(collected.anomalies);

    let content_type_norm = headers
        .iter()
        .find(|h| h.name_eq_ignore_ascii_case(b"content-type"))
        .map(|h| normalize_content_type(&h.value_str_lossy()));
    let content_encoding = headers
        .iter()
        .find(|h| h.name_eq_ignore_ascii_case(b"content-encoding"))
        .map(|h| h.value_str_lossy().trim().to_ascii_lowercase());
    let redirect_location = headers
        .iter()
        .find(|h| h.name_eq_ignore_ascii_case(b"location"))
        .map(|h| h.value_str_lossy().into_owned());

    let ttfb = first_byte_recv_mono_ns
        .map(|fb| Duration::from_nanos(fb.saturating_sub(last_byte_sent_mono_ns)));
    let headers_done = headers_done_mono_ns.unwrap_or(completed_mono_ns);
    let headers_read = first_byte_recv_mono_ns
        .map(|fb| Duration::from_nanos(headers_done.saturating_sub(fb)));
    let body_read = Some(Duration::from_nanos(
        completed_mono_ns.saturating_sub(headers_done),
    ));

    let timings = TimingReport {
        started_at_utc: started_utc,
        write_started_mono_ns,
        last_byte_sent_mono_ns,
        first_byte_recv_mono_ns,
        completed_mono_ns,
        queue_wait: conn_timings.queue_wait,
        dns: conn_timings.dns,
        tcp_connect: None,
        tls_handshake: conn_timings.quic_handshake,
        send: Duration::from_nanos(last_byte_sent_mono_ns.saturating_sub(write_started_mono_ns)),
        ttfb,
        headers_read,
        body_read,
        total: exchange_start.elapsed(),
    };

    let header_names_hash = hash_header_names(&headers);
    let structure_hash = compute_structure_hash(content_type_norm.as_deref(), &collected.stored_body);

    let raw_status_line = match status_code {
        Some(c) => Bytes::from(format!("HTTP/3 {c}")),
        None => Bytes::from_static(b"HTTP/3"),
    };

    let response = WireResponse {
        protocol: Protocol::Http3,
        status_code,
        raw_status_line,
        headers,
        body: collected.stored_body,
        trailers,
        raw_wire: raw_wire_capture.map(|b| b.freeze()),
        anomalies,
    };

    let metrics = ExchangeMetrics {
        status_code: response.status_code,
        protocol: Protocol::Http3,
        connection_reused,
        redirect_location,
        content_type: content_type_norm,
        content_encoding,
        timings,
        request_wire_bytes: sent_request.wire_bytes_len,
        request_body_bytes: req_body_len,
        response_wire_bytes: response_header_bytes + collected.wire_bytes,
        response_header_bytes,
        response_body_wire_bytes: collected.wire_bytes,
        response_body_decoded_bytes: collected.metrics.decoded_bytes,
        response_header_count: response.headers.len() as u16,
        response_line_count: collected.metrics.line_count,
        response_word_count: collected.metrics.word_count,
        response_char_count: collected.metrics.char_count,
        body_sha256: collected.metrics.sha256,
        body_simhash: collected.metrics.simhash,
        header_names_hash,
        structure_hash,
        anomaly_count: response.anomalies.len() as u16,
        body_truncated: collected.truncated,
    };

    Ok(H3ExchangeOutput {
        sent_request,
        response,
        metrics,
        stream_id,
    })
}
