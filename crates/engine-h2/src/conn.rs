//! Unified HTTP/2 connection supporting standard multiplexed requests, `Http2Profile`
//! fingerprinting, `WireRequest::RawFrames`, and atomic single-packet batch release.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use chrono::Utc;
use engine_core::{
    hash_header_names, normalize_content_type, BodyCollector, EngineError,
    ExchangeMetrics, HpackEncodingPolicy, HpackField, Http2Profile, ParseAnomaly, Protocol,
    PseudoHeader, RawHeader, RequestOptions, SentRequest, Target, TimingReport, WireRequest,
    WireResponse,
};
use engine_transport::{mono_now_ns, InstrumentedStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

use crate::frame::{
    decode_settings_entries, encode_ping, encode_raw_frame, encode_settings, encode_settings_ack,
    encode_window_update, encode_wire_frame, extract_data_payload, extract_headers_fragment,
    flags, frame_type, settings_id, try_decode_wire_frame, WireFrame, CLIENT_PREFACE,
};
use crate::hpack::{HpackDecoder, HpackEncoder};

#[derive(Clone, Copy, Debug, Default)]
pub struct H2ConnTimings {
    pub queue_wait: Duration,
    pub dns: Option<Duration>,
    pub tcp_connect: Option<Duration>,
    pub tls_handshake: Option<Duration>,
}

pub struct H2ExchangeOutput {
    pub stream_id: u32,
    pub sent_request: SentRequest,
    pub response: WireResponse,
    pub metrics: ExchangeMetrics,
}

/// Staged single-packet item waiting for atomic flush.
pub struct StagedH2Stream {
    pub stream_id: u32,
    pub req: WireRequest,
    pub opts: RequestOptions,
    pub prefix_wire: Bytes,
    pub closing_tail_data: Bytes,
    pub write_started_mono_ns: u64,
}

/// Unified sans-IO-backed HTTP/2 connection.
pub struct H2Connection {
    stream: InstrumentedStream,
    read_buf: BytesMut,
    encoder: HpackEncoder,
    decoder: HpackDecoder,
    profile: Http2Profile,
    next_stream_id: u32,
    peer_max_frame_size: usize,
    local_initial_window: u32,
    conn_recv_unacked: u32,
    goaway_received: bool,
    closed: bool,
}

/// The `RST_STREAM` error code for a stream that the server didn't process.
const REFUSED_STREAM: u32 = 0x7;

struct PendingStreamState {
    stream_id: u32,
    opts: RequestOptions,
    sent_request: SentRequest,
    req_body_len: u64,
    started_utc: chrono::DateTime<Utc>,
    exchange_start: Instant,
    write_started_mono_ns: u64,
    last_byte_sent_mono_ns: u64,
    first_byte_recv_mono_ns: Option<u64>,
    headers_done_mono_ns: Option<u64>,
    conn_timings: H2ConnTimings,
    connection_reused: bool,

    raw_wire_capture: Option<BytesMut>,
    header_block_buf: BytesMut,
    awaiting_continuation: bool,
    headers_complete: bool,
    status_code: Option<u16>,
    raw_status_line: Bytes,
    headers: Vec<RawHeader>,
    trailers: Vec<RawHeader>,
    response_header_bytes: u64,
    content_type_norm: Option<String>,
    content_encoding: Option<String>,
    redirect_location: Option<String>,
    body_collector: Option<BodyCollector>,
    stream_recv_unacked: u32,
    anomalies: Vec<ParseAnomaly>,
    done: bool,
    rst_error: Option<u32>,
    /// The server guarantees that it didn't process the request (RFC 9113, section 8.7).
    refused: bool,
}

impl PendingStreamState {
    fn into_output(self) -> Result<H2ExchangeOutput, EngineError> {
        if let Some(code) = self.rst_error {
            if !self.headers_complete {
                let msg = format!(
                    "HTTP/2 stream {} reset by peer (error_code={code:#x})",
                    self.stream_id
                );
                return Err(if self.refused {
                    EngineError::NotProcessed(msg)
                } else {
                    EngineError::ConnectionClosed(msg)
                });
            }
        }
        let completed_mono_ns = mono_now_ns();
        let collected = self
            .body_collector
            .unwrap_or_else(|| {
                let max_store = self.opts.max_response_body_bytes.unwrap_or(256 * 1024);
                let max_decoded = self.opts.max_decoded_body_bytes.unwrap_or(16 * 1024 * 1024);
                BodyCollector::new(self.content_encoding.clone(), max_store, max_decoded)
            })
            .finalize(self.content_type_norm.as_deref());

        let mut anomalies = self.anomalies;
        anomalies.extend(collected.anomalies);

        let ttfb = self
            .first_byte_recv_mono_ns
            .map(|fb| Duration::from_nanos(fb.saturating_sub(self.last_byte_sent_mono_ns)));
        let headers_read = match (self.first_byte_recv_mono_ns, self.headers_done_mono_ns) {
            (Some(fb), Some(hd)) => Some(Duration::from_nanos(hd.saturating_sub(fb))),
            _ => None,
        };
        let body_read = self
            .headers_done_mono_ns
            .map(|hd| Duration::from_nanos(completed_mono_ns.saturating_sub(hd)));

        let timings = TimingReport {
            started_at_utc: self.started_utc,
            write_started_mono_ns: self.write_started_mono_ns,
            last_byte_sent_mono_ns: self.last_byte_sent_mono_ns,
            first_byte_recv_mono_ns: self.first_byte_recv_mono_ns,
            completed_mono_ns,
            queue_wait: self.conn_timings.queue_wait,
            dns: self.conn_timings.dns,
            tcp_connect: self.conn_timings.tcp_connect,
            tls_handshake: self.conn_timings.tls_handshake,
            send: Duration::from_nanos(
                self.last_byte_sent_mono_ns
                    .saturating_sub(self.write_started_mono_ns),
            ),
            ttfb,
            headers_read,
            body_read,
            total: self.exchange_start.elapsed(),
        };

        let header_names_hash = hash_header_names(&self.headers);

        let response = WireResponse {
            protocol: Protocol::Http2,
            status_code: self.status_code,
            raw_status_line: self.raw_status_line,
            headers: self.headers,
            body: collected.stored_body,
            trailers: self.trailers,
            raw_wire: self.raw_wire_capture.map(|b| b.freeze()),
            anomalies,
        };

        let metrics = ExchangeMetrics {
            status_code: response.status_code,
            protocol: Protocol::Http2,
            connection_reused: self.connection_reused,
            redirect_location: self.redirect_location,
            redirect_refused: None,
            content_type: self.content_type_norm,
            content_encoding: self.content_encoding,
            timings,
            request_wire_bytes: self.sent_request.wire_bytes_len,
            request_body_bytes: self.req_body_len,
            response_wire_bytes: self.response_header_bytes + collected.wire_bytes,
            response_header_bytes: self.response_header_bytes,
            response_body_wire_bytes: collected.wire_bytes,
            response_body_decoded_bytes: collected.metrics.decoded_bytes,
            response_header_count: response.headers.len() as u16,
            response_line_count: collected.metrics.line_count,
            response_word_count: collected.metrics.word_count,
            response_char_count: collected.metrics.char_count,
            body_sha256: collected.metrics.sha256,
            body_simhash: collected.metrics.simhash,
            header_names_hash,
            structure_hash: collected.structure_hash,
            anomaly_count: response.anomalies.len() as u16,
            body_truncated: collected.truncated,
            request_body_truncated: false,
        };

        Ok(H2ExchangeOutput {
            stream_id: self.stream_id,
            sent_request: self.sent_request,
            response,
            metrics,
        })
    }
}

impl H2Connection {
    /// Perform the HTTP/2 client preface + `SETTINGS` + optional connection `WINDOW_UPDATE`
    /// handshake using the exact wire layout of `profile`.
    pub async fn handshake(
        mut stream: InstrumentedStream,
        profile: Http2Profile,
    ) -> Result<Self, EngineError> {
        let mut decoder_max = 4096usize;
        let mut local_initial_window = 65535u32;
        for &(id, val) in &profile.initial_settings {
            if id == settings_id::HEADER_TABLE_SIZE {
                decoder_max = val as usize;
            } else if id == settings_id::INITIAL_WINDOW_SIZE {
                local_initial_window = val;
            }
        }

        let mut preface_buf = BytesMut::with_capacity(128);
        preface_buf.extend_from_slice(CLIENT_PREFACE);
        encode_settings(&profile.initial_settings, &mut preface_buf);
        if let Some(win_inc) = profile.initial_connection_window_update {
            if win_inc > 0 {
                encode_window_update(0, win_inc, &mut preface_buf);
            }
        }

        stream
            .write_all(&preface_buf)
            .await
            .map_err(|e| EngineError::Transport(format!("H2 preface write failed: {e}")))?;
        stream
            .flush()
            .await
            .map_err(|e| EngineError::Transport(format!("H2 preface flush failed: {e}")))?;

        Ok(Self {
            stream,
            read_buf: BytesMut::with_capacity(16384),
            encoder: HpackEncoder::default(),
            decoder: HpackDecoder::new(decoder_max),
            profile,
            next_stream_id: 1,
            peer_max_frame_size: 16384,
            local_initial_window,
            conn_recv_unacked: 0,
            goaway_received: false,
            closed: false,
        })
    }

    pub fn is_healthy(&self) -> bool {
        !self.closed && !self.goaway_received
    }

    pub fn profile(&self) -> &Http2Profile {
        &self.profile
    }

    pub fn set_nodelay(&self, enabled: bool) -> Result<(), EngineError> {
        self.stream.set_nodelay(enabled)
    }

    pub fn set_cork(&self, enabled: bool) -> Result<(), EngineError> {
        self.stream.set_cork(enabled)
    }

    pub async fn write_raw(&mut self, bytes: &[u8]) -> Result<(), EngineError> {
        self.stream
            .write_all(bytes)
            .await
            .map_err(|e| EngineError::Transport(format!("H2 write_raw failed: {e}")))
    }

    pub async fn flush(&mut self) -> Result<(), EngineError> {
        self.stream
            .flush()
            .await
            .map_err(|e| EngineError::Transport(format!("H2 flush failed: {e}")))
    }

    pub async fn read_raw(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize, EngineError> {
        if !self.read_buf.is_empty() {
            let take = buf.len().min(self.read_buf.len());
            let chunk = self.read_buf.split_to(take);
            buf[..take].copy_from_slice(&chunk);
            return Ok(take);
        }
        let n = tokio::time::timeout(timeout, self.stream.read(buf))
            .await
            .map_err(|_| EngineError::Timeout {
                stage: "read_raw",
                detail: "H2 read_raw timed out".into(),
            })?
            .map_err(|e| EngineError::Transport(format!("H2 read_raw failed: {e}")))?;
        if n == 0 {
            self.closed = true;
        }
        Ok(n)
    }

    fn alloc_stream_id(&mut self) -> u32 {
        let sid = self.next_stream_id;
        self.next_stream_id = self.next_stream_id.wrapping_add(2);
        sid
    }

    /// Send an HTTP/2 `PING` frame and await its matching `PING ACK` (useful for warming TCP cwnd
    /// and completing server `SETTINGS` exchange before staging a single-packet gate).
    pub async fn ping(&mut self, opaque: [u8; 8], timeout: Duration) -> Result<Duration, EngineError> {
        let start = Instant::now();
        let mut buf = BytesMut::with_capacity(17);
        encode_ping(opaque, false, &mut buf);
        self.stream
            .write_all(&buf)
            .await
            .map_err(|e| EngineError::Transport(format!("H2 PING write failed: {e}")))?;
        self.stream
            .flush()
            .await
            .map_err(|e| EngineError::Transport(format!("H2 PING flush failed: {e}")))?;

        let mut empty_streams = HashMap::new();
        tokio::time::timeout(timeout, async {
            loop {
                let frame = self.read_next_frame(timeout).await?;
                if frame.header.frame_type == frame_type::PING
                    && (frame.header.flags & flags::ACK) != 0
                    && frame.payload.as_ref() == opaque
                {
                    return Ok::<(), EngineError>(());
                }
                self.handle_frame(frame, &mut empty_streams).await?;
            }
        })
        .await
        .map_err(|_| EngineError::Timeout {
            stage: "h2_ping",
            detail: "timed out awaiting H2 PING ACK".into(),
        })??;

        Ok(start.elapsed())
    }

    /// Execute a single HTTP/2 request (`WireRequest::Structured` or `WireRequest::RawFrames`).
    pub async fn send_request(
        &mut self,
        req: &WireRequest,
        target: &Target,
        opts: &RequestOptions,
        connection_reused: bool,
        conn_timings: H2ConnTimings,
    ) -> Result<H2ExchangeOutput, EngineError> {
        let stream_id = self.alloc_stream_id();
        let started_utc = Utc::now();
        let exchange_start = Instant::now();

        let (wire_bytes, req_body_len) = self.encode_full_request(stream_id, req, target)?;
        let sent_request = SentRequest::from_wire(req.clone(), &wire_bytes, opts.capture_raw_wire);

        let write_started_mono_ns = mono_now_ns();
        self.stream
            .write_all(&wire_bytes)
            .await
            .map_err(|e| EngineError::Transport(format!("H2 request write failed: {e}")))?;
        self.stream
            .flush()
            .await
            .map_err(|e| EngineError::Transport(format!("H2 request flush failed: {e}")))?;
        let last_byte_sent_mono_ns = mono_now_ns();

        let mut pending = HashMap::new();
        pending.insert(
            stream_id,
            PendingStreamState {
                stream_id,
                opts: opts.clone(),
                sent_request,
                req_body_len,
                started_utc,
                exchange_start,
                write_started_mono_ns,
                last_byte_sent_mono_ns,
                first_byte_recv_mono_ns: None,
                headers_done_mono_ns: None,
                conn_timings,
                connection_reused,
                raw_wire_capture: opts.capture_raw_wire.then(BytesMut::new),
                header_block_buf: BytesMut::new(),
                awaiting_continuation: false,
                headers_complete: false,
                status_code: None,
                raw_status_line: Bytes::new(),
                headers: Vec::new(),
                trailers: Vec::new(),
                response_header_bytes: 0,
                content_type_norm: None,
                content_encoding: None,
                redirect_location: None,
                body_collector: None,
                stream_recv_unacked: 0,
                anomalies: Vec::new(),
                done: false,
                rst_error: None,
                refused: false,
            },
        );

        tokio::time::timeout(opts.timeouts.total, self.drive_streams(&mut pending, opts.timeouts.read))
            .await
            .map_err(|_| EngineError::Timeout {
                stage: "total",
                detail: "HTTP/2 exchange exceeded total timeout".into(),
            })??;

        let state = pending.remove(&stream_id).unwrap();
        state.into_output()
    }

    /// Stage `K` requests across separate HTTP/2 streams on this single connection,
    /// sending `HEADERS(END_HEADERS, !END_STREAM)` + prefix `DATA`, and withholding
    /// each stream's closing `DATA(END_STREAM)` frame for atomic single-packet release.
    pub async fn stage_single_packet(
        &mut self,
        items: &[(WireRequest, Target, RequestOptions)],
        split_bytes: usize,
        warm_ping: bool,
    ) -> Result<Vec<StagedH2Stream>, EngineError> {
        if warm_ping {
            self.ping(*b"WARMPING", Duration::from_secs(5)).await?;
        }

        let mut staged = Vec::with_capacity(items.len());
        let mut prefix_bundle = BytesMut::new();
        let write_started_mono_ns = mono_now_ns();

        for (req, target, opts) in items {
            let stream_id = self.alloc_stream_id();
            let (prefix_bytes, tail_data) =
                self.encode_staged_request(stream_id, req, target, split_bytes)?;
            prefix_bundle.extend_from_slice(&prefix_bytes);
            staged.push(StagedH2Stream {
                stream_id,
                req: req.clone(),
                opts: opts.clone(),
                prefix_wire: prefix_bytes,
                closing_tail_data: tail_data,
                write_started_mono_ns,
            });
        }

        // Flush all staged prefixes so the server parses every stream's headers and stalls
        // awaiting END_STREAM before release().
        let _ = self.set_nodelay(true);
        self.stream
            .write_all(&prefix_bundle)
            .await
            .map_err(|e| EngineError::Transport(format!("H2 single-packet stage write failed: {e}")))?;
        self.stream
            .flush()
            .await
            .map_err(|e| EngineError::Transport(format!("H2 single-packet stage flush failed: {e}")))?;

        Ok(staged)
    }

    /// Atomically emit all `K` closing `DATA(END_STREAM)` frames in ONE single contiguous write
    /// (optionally bracketed by `TCP_CORK` on Linux), then demultiplex all `K` responses.
    pub async fn release_single_packet(
        &mut self,
        staged: Vec<StagedH2Stream>,
        use_tcp_cork: bool,
        conn_timings: H2ConnTimings,
    ) -> Result<Vec<Result<H2ExchangeOutput, EngineError>>, EngineError> {
        if staged.is_empty() {
            return Ok(Vec::new());
        }

        // Pack all K closing frames into ONE contiguous buffer so the kernel sends one TCP packet.
        let mut release_buf = BytesMut::with_capacity(staged.len() * 16);
        let mut closing_frames: Vec<Bytes> = Vec::with_capacity(staged.len());
        for s in &staged {
            let start = release_buf.len();
            encode_wire_frame(
                frame_type::DATA,
                flags::END_STREAM,
                s.stream_id,
                &s.closing_tail_data,
                &mut release_buf,
            );
            closing_frames.push(Bytes::copy_from_slice(&release_buf[start..]));
        }

        let started_utc = Utc::now();
        let exchange_start = Instant::now();

        if use_tcp_cork {
            let _ = self.set_cork(true);
        }
        self.stream
            .write_all(&release_buf)
            .await
            .map_err(|e| EngineError::Transport(format!("H2 single-packet release write failed: {e}")))?;
        self.stream
            .flush()
            .await
            .map_err(|e| EngineError::Transport(format!("H2 single-packet release flush failed: {e}")))?;
        if use_tcp_cork {
            let _ = self.set_cork(false);
            let _ = self.set_nodelay(true);
        }
        let release_mono_ns = mono_now_ns();

        let mut order = Vec::with_capacity(staged.len());
        let mut pending = HashMap::with_capacity(staged.len());
        let max_total = staged
            .iter()
            .map(|s| s.opts.timeouts.total)
            .max()
            .unwrap_or(Duration::from_secs(30));
        let max_read = staged
            .iter()
            .map(|s| s.opts.timeouts.read)
            .max()
            .unwrap_or(Duration::from_secs(30));

        for (idx, (s, close_wire)) in staged.into_iter().zip(closing_frames).enumerate() {
            order.push(s.stream_id);
            let mut full_wire = BytesMut::with_capacity(s.prefix_wire.len() + close_wire.len());
            full_wire.extend_from_slice(&s.prefix_wire);
            full_wire.extend_from_slice(&close_wire);
            let full_wire = full_wire.freeze();

            let sent_request =
                SentRequest::from_wire(s.req.clone(), &full_wire, s.opts.capture_raw_wire);
            let req_body_len = match &s.req {
                WireRequest::Structured { body, .. } => body.len() as u64,
                _ => 0,
            };

            pending.insert(
                s.stream_id,
                PendingStreamState {
                    stream_id: s.stream_id,
                    opts: s.opts.clone(),
                    sent_request,
                    req_body_len,
                    started_utc,
                    exchange_start,
                    write_started_mono_ns: s.write_started_mono_ns,
                    last_byte_sent_mono_ns: release_mono_ns,
                    first_byte_recv_mono_ns: None,
                    headers_done_mono_ns: None,
                    conn_timings: if idx == 0 {
                        conn_timings
                    } else {
                        H2ConnTimings::default()
                    },
                    connection_reused: idx > 0,
                    raw_wire_capture: s.opts.capture_raw_wire.then(BytesMut::new),
                    header_block_buf: BytesMut::new(),
                    awaiting_continuation: false,
                    headers_complete: false,
                    status_code: None,
                    raw_status_line: Bytes::new(),
                    headers: Vec::new(),
                    trailers: Vec::new(),
                    response_header_bytes: 0,
                    content_type_norm: None,
                    content_encoding: None,
                    redirect_location: None,
                    body_collector: None,
                    stream_recv_unacked: 0,
                    anomalies: Vec::new(),
                    done: false,
                    rst_error: None,
                    refused: false,
                },
            );
        }

        tokio::time::timeout(max_total, self.drive_streams(&mut pending, max_read))
            .await
            .map_err(|_| EngineError::Timeout {
                stage: "total",
                detail: "HTTP/2 single-packet batch exceeded total timeout".into(),
            })??;

        let mut results = Vec::with_capacity(order.len());
        for sid in order {
            if let Some(st) = pending.remove(&sid) {
                results.push(st.into_output());
            }
        }
        Ok(results)
    }

    fn encode_full_request(
        &mut self,
        stream_id: u32,
        req: &WireRequest,
        target: &Target,
    ) -> Result<(Bytes, u64), EngineError> {
        match req {
            WireRequest::RawBytes { .. } => Err(EngineError::Serialization(
                "WireRequest::RawBytes is HTTP/1.x only; use WireRequest::Structured or WireRequest::RawFrames for HTTP/2".into(),
            )),
            WireRequest::RawFrames { frames } => {
                let mut out = BytesMut::new();
                for f in frames {
                    encode_raw_frame(f, stream_id, &mut self.encoder, &mut out);
                }
                Ok((out.freeze(), 0))
            }
            WireRequest::Structured {
                method,
                target: req_target,
                headers,
                body,
                fixups,
                ..
            } => {
                let fields = build_h2_header_fields(
                    method,
                    req_target,
                    headers,
                    target,
                    &self.profile,
                    fixups.h2_lowercase_headers,
                );
                let mut hpack_block = BytesMut::new();
                self.encoder
                    .encode(&fields, HpackEncodingPolicy::Standard, &mut hpack_block);

                let mut out = BytesMut::with_capacity(hpack_block.len() + body.len() + 32);
                let has_body = !body.is_empty();
                self.write_header_frames(stream_id, &hpack_block, !has_body, &mut out);
                if has_body {
                    self.write_data_frames(stream_id, body, true, &mut out);
                }
                Ok((out.freeze(), body.len() as u64))
            }
        }
    }

    fn encode_staged_request(
        &mut self,
        stream_id: u32,
        req: &WireRequest,
        target: &Target,
        split_bytes: usize,
    ) -> Result<(Bytes, Bytes), EngineError> {
        match req {
            WireRequest::Structured {
                method,
                target: req_target,
                headers,
                body,
                fixups,
                ..
            } => {
                let fields = build_h2_header_fields(
                    method,
                    req_target,
                    headers,
                    target,
                    &self.profile,
                    fixups.h2_lowercase_headers,
                );
                let mut hpack_block = BytesMut::new();
                self.encoder
                    .encode(&fields, HpackEncodingPolicy::Standard, &mut hpack_block);

                let mut prefix = BytesMut::with_capacity(hpack_block.len() + body.len() + 32);
                // Always send HEADERS with END_HEADERS and WITHOUT END_STREAM so multiple streams
                // can be staged concurrently on one H2 connection!
                self.write_header_frames(stream_id, &hpack_block, false, &mut prefix);

                let tail = if body.is_empty() {
                    Bytes::new()
                } else {
                    let hold = split_bytes.max(1).min(body.len());
                    let split_at = body.len() - hold;
                    if split_at > 0 {
                        self.write_data_frames(stream_id, &body[..split_at], false, &mut prefix);
                    }
                    body.slice(split_at..)
                };
                Ok((prefix.freeze(), tail))
            }
            WireRequest::RawFrames { frames } => {
                let mut prefix = BytesMut::new();
                for f in frames {
                    encode_raw_frame(f, stream_id, &mut self.encoder, &mut prefix);
                }
                Ok((prefix.freeze(), Bytes::new()))
            }
            WireRequest::RawBytes { .. } => Err(EngineError::Serialization(
                "WireRequest::RawBytes cannot be staged on HTTP/2".into(),
            )),
        }
    }

    fn write_header_frames(
        &self,
        stream_id: u32,
        block: &[u8],
        end_stream: bool,
        dst: &mut BytesMut,
    ) {
        let max_sz = self.peer_max_frame_size.max(16384);
        if block.len() <= max_sz {
            let mut fl = flags::END_HEADERS;
            if end_stream {
                fl |= flags::END_STREAM;
            }
            encode_wire_frame(frame_type::HEADERS, fl, stream_id, block, dst);
        } else {
            let mut chunks = block.chunks(max_sz).peekable();
            let mut first = true;
            while let Some(chunk) = chunks.next() {
                let is_last = chunks.peek().is_none();
                if first {
                    let mut fl = if is_last { flags::END_HEADERS } else { 0 };
                    if end_stream {
                        fl |= flags::END_STREAM;
                    }
                    encode_wire_frame(frame_type::HEADERS, fl, stream_id, chunk, dst);
                    first = false;
                } else {
                    let fl = if is_last { flags::END_HEADERS } else { 0 };
                    encode_wire_frame(frame_type::CONTINUATION, fl, stream_id, chunk, dst);
                }
            }
        }
    }

    fn write_data_frames(
        &self,
        stream_id: u32,
        body: &[u8],
        end_stream: bool,
        dst: &mut BytesMut,
    ) {
        let max_sz = self.peer_max_frame_size.max(16384);
        let mut chunks = body.chunks(max_sz).peekable();
        while let Some(chunk) = chunks.next() {
            let is_last = chunks.peek().is_none();
            let fl = if is_last && end_stream {
                flags::END_STREAM
            } else {
                0
            };
            encode_wire_frame(frame_type::DATA, fl, stream_id, chunk, dst);
        }
    }

    async fn drive_streams(
        &mut self,
        pending: &mut HashMap<u32, PendingStreamState>,
        read_timeout: Duration,
    ) -> Result<(), EngineError> {
        while pending.values().any(|s| !s.done) {
            let frame = self.read_next_frame(read_timeout).await?;
            self.handle_frame(frame, pending).await?;
        }
        Ok(())
    }

    async fn read_next_frame(&mut self, read_timeout: Duration) -> Result<WireFrame, EngineError> {
        loop {
            if let Some(frame) = try_decode_wire_frame(&mut self.read_buf) {
                return Ok(frame);
            }
            let mut tmp = [0u8; 16384];
            let n = tokio::time::timeout(read_timeout, self.stream.read(&mut tmp))
                .await
                .map_err(|_| EngineError::Timeout {
                    stage: "read",
                    detail: "HTTP/2 frame read timed out".into(),
                })?
                .map_err(|e| {
                    self.closed = true;
                    EngineError::ConnectionClosed(format!("HTTP/2 read failed: {e}"))
                })?;
            if n == 0 {
                self.closed = true;
                return Err(EngineError::ConnectionClosed(
                    "peer closed HTTP/2 connection while streams were active".into(),
                ));
            }
            self.read_buf.extend_from_slice(&tmp[..n]);
        }
    }

    async fn handle_frame(
        &mut self,
        frame: WireFrame,
        pending: &mut HashMap<u32, PendingStreamState>,
    ) -> Result<(), EngineError> {
        let sid = frame.header.stream_id;
        let mut control_reply = BytesMut::new();

        match frame.header.frame_type {
            frame_type::SETTINGS => {
                if (frame.header.flags & flags::ACK) == 0 {
                    for (id, val) in decode_settings_entries(&frame.payload) {
                        match id {
                            settings_id::HEADER_TABLE_SIZE => {
                                self.encoder.set_max_table_size(val as usize);
                            }
                            settings_id::MAX_FRAME_SIZE
                                if (16384..=16_777_215).contains(&val) =>
                            {
                                self.peer_max_frame_size = val as usize;
                            }
                            _ => {}
                        }
                    }
                    encode_settings_ack(&mut control_reply);
                }
            }
            frame_type::PING => {
                if (frame.header.flags & flags::ACK) == 0 && frame.payload.len() == 8 {
                    let mut opaque = [0u8; 8];
                    opaque.copy_from_slice(&frame.payload);
                    encode_ping(opaque, true, &mut control_reply);
                }
            }
            frame_type::GOAWAY => {
                self.goaway_received = true;
                let last_sid = if frame.payload.len() >= 4 {
                    u32::from_be_bytes([
                        frame.payload[0],
                        frame.payload[1],
                        frame.payload[2],
                        frame.payload[3],
                    ]) & 0x7fff_ffff
                } else {
                    0
                };
                let err_code = if frame.payload.len() >= 8 {
                    u32::from_be_bytes([
                        frame.payload[4],
                        frame.payload[5],
                        frame.payload[6],
                        frame.payload[7],
                    ])
                } else {
                    0
                };
                for st in pending.values_mut() {
                    if !st.done && st.stream_id > last_sid {
                        st.rst_error = Some(err_code);
                        st.refused = frame.payload.len() >= 4;
                        st.done = true;
                    }
                }
            }
            frame_type::RST_STREAM => {
                if let Some(st) = pending.get_mut(&sid) {
                    let code = if frame.payload.len() >= 4 {
                        u32::from_be_bytes([
                            frame.payload[0],
                            frame.payload[1],
                            frame.payload[2],
                            frame.payload[3],
                        ])
                    } else {
                        0
                    };
                    st.rst_error = Some(code);
                    st.refused = code == REFUSED_STREAM;
                    st.done = true;
                }
            }
            frame_type::WINDOW_UPDATE | frame_type::PRIORITY => {}
            frame_type::HEADERS => {
                if let Some(st) = pending.get_mut(&sid) {
                    let now = mono_now_ns();
                    if st.first_byte_recv_mono_ns.is_none() {
                        st.first_byte_recv_mono_ns = Some(now);
                    }
                    if let Some(cap) = &mut st.raw_wire_capture {
                        frame.header.encode(cap);
                        cap.extend_from_slice(&frame.payload);
                    }
                    st.response_header_bytes += 9 + frame.payload.len() as u64;
                    let frag = extract_headers_fragment(&frame)?;
                    st.header_block_buf.extend_from_slice(frag);
                    let end_headers = (frame.header.flags & flags::END_HEADERS) != 0;
                    let end_stream = (frame.header.flags & flags::END_STREAM) != 0;
                    if end_headers {
                        st.awaiting_continuation = false;
                        self.finish_header_block(st, end_stream, now)?;
                    } else {
                        st.awaiting_continuation = true;
                        if end_stream {
                            st.done = true;
                        }
                    }
                }
            }
            frame_type::CONTINUATION => {
                if let Some(st) = pending.get_mut(&sid) {
                    let now = mono_now_ns();
                    if let Some(cap) = &mut st.raw_wire_capture {
                        frame.header.encode(cap);
                        cap.extend_from_slice(&frame.payload);
                    }
                    st.response_header_bytes += 9 + frame.payload.len() as u64;
                    st.header_block_buf.extend_from_slice(&frame.payload);
                    if (frame.header.flags & flags::END_HEADERS) != 0 {
                        st.awaiting_continuation = false;
                        let already_end = st.done;
                        self.finish_header_block(st, already_end, now)?;
                    }
                }
            }
            frame_type::DATA => {
                let raw_len = frame.payload.len() as u32;
                if let Some(st) = pending.get_mut(&sid) {
                    if st.first_byte_recv_mono_ns.is_none() {
                        st.first_byte_recv_mono_ns = Some(mono_now_ns());
                    }
                    if let Some(cap) = &mut st.raw_wire_capture {
                        frame.header.encode(cap);
                        cap.extend_from_slice(&frame.payload);
                    }
                    let data = extract_data_payload(&frame)?;
                    if st.body_collector.is_none() {
                        let max_store = st.opts.max_response_body_bytes.unwrap_or(256 * 1024);
                        let max_decoded = st
                            .opts
                            .max_decoded_body_bytes
                            .unwrap_or(16 * 1024 * 1024);
                        st.body_collector = Some(BodyCollector::new(
                            st.content_encoding.clone(),
                            max_store,
                            max_decoded,
                        ));
                    }
                    if let Some(collector) = &mut st.body_collector {
                        collector.push_wire_chunk(data);
                    }

                    // Replenish stream & connection flow-control windows when > half consumed.
                    st.stream_recv_unacked += raw_len;
                    self.conn_recv_unacked += raw_len;
                    let threshold = (self.local_initial_window / 2).max(16384);
                    if st.stream_recv_unacked >= threshold && (frame.header.flags & flags::END_STREAM) == 0 {
                        encode_window_update(sid, st.stream_recv_unacked, &mut control_reply);
                        st.stream_recv_unacked = 0;
                    }
                    if self.conn_recv_unacked >= threshold {
                        encode_window_update(0, self.conn_recv_unacked, &mut control_reply);
                        self.conn_recv_unacked = 0;
                    }

                    if (frame.header.flags & flags::END_STREAM) != 0 {
                        st.done = true;
                    }
                } else if raw_len > 0 {
                    encode_window_update(0, raw_len, &mut control_reply);
                }
            }
            _ => {
                // Ignore unknown extension frames per RFC 9113 §5.5.
            }
        }

        if !control_reply.is_empty() {
            self.stream
                .write_all(&control_reply)
                .await
                .map_err(|e| EngineError::Transport(format!("H2 control frame write failed: {e}")))?;
            self.stream
                .flush()
                .await
                .map_err(|e| EngineError::Transport(format!("H2 control frame flush failed: {e}")))?;
        }

        Ok(())
    }

    fn finish_header_block(
        &mut self,
        st: &mut PendingStreamState,
        end_stream: bool,
        now_mono_ns: u64,
    ) -> Result<(), EngineError> {
        let block = st.header_block_buf.split();
        let decoded = self.decoder.decode(&block)?;

        if !st.headers_complete {
            let mut status: Option<u16> = None;
            let mut regular = Vec::with_capacity(decoded.len());
            for h in decoded {
                if h.name.as_ref() == b":status" {
                    let s = h.value_str_lossy();
                    status = s.trim().parse::<u16>().ok();
                } else {
                    regular.push(h);
                }
            }

            // Skip interim 1xx responses (RFC 9113 §8.1) and keep waiting for final headers.
            if matches!(status, Some(100..=199)) {
                return Ok(());
            }

            st.status_code = status;
            st.raw_status_line = match status {
                Some(code) => Bytes::from(format!("HTTP/2 {code}")),
                None => Bytes::from_static(b"HTTP/2"),
            };

            st.content_type_norm = regular
                .iter()
                .find(|h| h.name_eq_ignore_ascii_case(b"content-type"))
                .map(|h| normalize_content_type(&h.value_str_lossy()));
            st.content_encoding = regular
                .iter()
                .find(|h| h.name_eq_ignore_ascii_case(b"content-encoding"))
                .map(|h| h.value_str_lossy().trim().to_ascii_lowercase());
            st.redirect_location = regular
                .iter()
                .find(|h| h.name_eq_ignore_ascii_case(b"location"))
                .map(|h| h.value_str_lossy().trim().to_string());

            let max_store = st.opts.max_response_body_bytes.unwrap_or(256 * 1024);
            let max_decoded = st
                .opts
                .max_decoded_body_bytes
                .unwrap_or(16 * 1024 * 1024);
            st.body_collector = Some(BodyCollector::new(
                st.content_encoding.clone(),
                max_store,
                max_decoded,
            ));

            st.headers = regular;
            st.headers_complete = true;
            st.headers_done_mono_ns = Some(now_mono_ns);
        } else {
            // Subsequent HEADERS block = HTTP/2 trailers.
            st.trailers.extend(decoded);
        }

        if end_stream {
            st.done = true;
        }
        Ok(())
    }
}

/// Convert structured HTTP request fields into ordered HTTP/2 HPACK fields honoring
/// `Http2Profile::pseudo_header_order` and `lowercase_headers` (`FixupPolicy::h2_lowercase_headers`).
pub fn build_h2_header_fields(
    method: &Bytes,
    req_target: &Bytes,
    headers: &[RawHeader],
    target: &Target,
    profile: &Http2Profile,
    lowercase_headers: bool,
) -> Vec<HpackField> {
    let authority = headers
        .iter()
        .find(|h| h.name_eq_ignore_ascii_case(b"host") || h.name.as_ref() == b":authority")
        .map(|h| h.value.clone())
        .unwrap_or_else(|| Bytes::from(target.host_header_value()));

    let scheme = Bytes::from_static(target.scheme.as_str().as_bytes());
    let path = if req_target.is_empty() {
        Bytes::from_static(b"/")
    } else {
        req_target.clone()
    };

    let mut out = Vec::with_capacity(4 + headers.len());
    for pseudo in profile.pseudo_header_order {
        let (name, value) = match pseudo {
            PseudoHeader::Method => (Bytes::from_static(b":method"), method.clone()),
            PseudoHeader::Authority => (Bytes::from_static(b":authority"), authority.clone()),
            PseudoHeader::Scheme => (Bytes::from_static(b":scheme"), scheme.clone()),
            PseudoHeader::Path => (Bytes::from_static(b":path"), path.clone()),
        };
        out.push(HpackField {
            name,
            value,
            never_index: false,
        });
    }

    for h in headers {
        if lowercase_headers {
            // Strip H1-only connection headers and Host (already emitted as :authority).
            if h.name_eq_ignore_ascii_case(b"host")
                || h.name_eq_ignore_ascii_case(b"connection")
                || h.name_eq_ignore_ascii_case(b"keep-alive")
                || h.name_eq_ignore_ascii_case(b"proxy-connection")
                || h.name_eq_ignore_ascii_case(b"transfer-encoding")
                || h.name_eq_ignore_ascii_case(b"upgrade")
                || h.name.starts_with(b":")
            {
                continue;
            }
            let lowered: Vec<u8> = h.name.iter().map(|b| b.to_ascii_lowercase()).collect();
            let never_index = lowered == b"authorization" || lowered == b"cookie";
            out.push(HpackField {
                name: Bytes::from(lowered),
                value: h.value.clone(),
                never_index,
            });
        } else {
            // Verbatim non-RFC mode: preserve exact header casing/names as supplied.
            out.push(HpackField {
                name: h.name.clone(),
                value: h.value.clone(),
                never_index: false,
            });
        }
    }

    out
}

struct MuxSendCmd {
    req: WireRequest,
    target: Target,
    opts: RequestOptions,
    connection_reused: bool,
    conn_timings: H2ConnTimings,
    reply: oneshot::Sender<Result<H2ExchangeOutput, EngineError>>,
}

/// Cloneable concurrent multiplexed HTTP/2 client backed by a single background I/O driver task.
/// Allows up to `max_streams` concurrent requests to share one TCP/TLS+H2 socket with coalesced
/// writes and zero HPACK lock contention.
#[derive(Clone)]
pub struct H2MultiplexClient {
    tx: mpsc::Sender<MuxSendCmd>,
    healthy: Arc<AtomicBool>,
    in_flight: Arc<AtomicUsize>,
}

impl H2MultiplexClient {
    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Relaxed) && !self.tx.is_closed()
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Relaxed)
    }

    /// Submit an HTTP/2 request on a new stream multiplexed over the shared connection.
    pub async fn send_request(
        &self,
        req: WireRequest,
        target: Target,
        opts: RequestOptions,
        connection_reused: bool,
        conn_timings: H2ConnTimings,
    ) -> Result<H2ExchangeOutput, EngineError> {
        let total_timeout = opts.timeouts.total;
        let (reply_tx, reply_rx) = oneshot::channel();
        self.in_flight.fetch_add(1, Ordering::Relaxed);

        let cmd = MuxSendCmd {
            req,
            target,
            opts,
            connection_reused,
            conn_timings,
            reply: reply_tx,
        };

        if self.tx.send(cmd).await.is_err() {
            self.in_flight.fetch_sub(1, Ordering::Relaxed);
            return Err(EngineError::NotProcessed(
                "HTTP/2 multiplex driver closed".into(),
            ));
        }

        let res = tokio::time::timeout(total_timeout, reply_rx)
            .await
            .map_err(|_| EngineError::Timeout {
                stage: "total",
                detail: "HTTP/2 multiplexed exchange exceeded total timeout".into(),
            })?
            .map_err(|_| {
                EngineError::ConnectionClosed("HTTP/2 multiplex driver dropped stream".into())
            })?;

        res
    }
}

impl H2Connection {
    /// Convert this `H2Connection` into a concurrent, cloneable `H2MultiplexClient` driven by a
    /// dedicated background Tokio task.
    pub fn into_multiplexed(mut self) -> H2MultiplexClient {
        let (tx, mut rx) = mpsc::channel::<MuxSendCmd>(256);
        let healthy = Arc::new(AtomicBool::new(self.is_healthy()));
        let in_flight = Arc::new(AtomicUsize::new(0));

        let healthy_drv = healthy.clone();
        let in_flight_drv = in_flight.clone();

        tokio::spawn(async move {
            let mut pending: HashMap<u32, PendingStreamState> = HashMap::new();
            let mut responders: HashMap<u32, oneshot::Sender<Result<H2ExchangeOutput, EngineError>>> =
                HashMap::new();
            let mut tmp = [0u8; 16384];
            let mut rx_open = true;

            loop {
                if !rx_open && pending.is_empty() {
                    break;
                }

                // Drain any already-buffered frames before polling the socket.
                let mut frame_err: Option<EngineError> = None;
                while let Some(frame) = try_decode_wire_frame(&mut self.read_buf) {
                    if let Err(e) = self.handle_frame(frame, &mut pending).await {
                        frame_err = Some(e);
                        break;
                    }
                    flush_completed_mux(&mut pending, &mut responders, &in_flight_drv);
                }
                if let Some(e) = frame_err {
                    healthy_drv.store(false, Ordering::Relaxed);
                    fail_all_mux(&mut pending, &mut responders, &in_flight_drv, &e.to_string());
                    break;
                }
                healthy_drv.store(self.is_healthy(), Ordering::Relaxed);

                tokio::select! {
                    maybe_cmd = rx.recv(), if rx_open => {
                        match maybe_cmd {
                            Some(first_cmd) => {
                                // Coalesce all immediately queued commands into ONE socket write!
                                let mut batch = vec![first_cmd];
                                while batch.len() < 64 {
                                    match rx.try_recv() {
                                        Ok(c) => batch.push(c),
                                        Err(_) => break,
                                    }
                                }

                                let mut out_buf = BytesMut::new();
                                let mut staged_entries = Vec::with_capacity(batch.len());
                                let write_started = mono_now_ns();

                                for cmd in batch {
                                    if !self.is_healthy() {
                                        in_flight_drv.fetch_sub(1, Ordering::Relaxed);
                                        let _ = cmd.reply.send(Err(EngineError::NotProcessed(
                                            "HTTP/2 connection received GOAWAY or closed".into(),
                                        )));
                                        continue;
                                    }
                                    let stream_id = self.alloc_stream_id();
                                    match self.encode_full_request(stream_id, &cmd.req, &cmd.target) {
                                        Ok((wire_bytes, req_body_len)) => {
                                            let sent_request = SentRequest::from_wire(
                                                cmd.req,
                                                &wire_bytes,
                                                cmd.opts.capture_raw_wire,
                                            );
                                            out_buf.extend_from_slice(&wire_bytes);
                                            staged_entries.push((
                                                stream_id,
                                                cmd.opts,
                                                sent_request,
                                                req_body_len,
                                                cmd.connection_reused,
                                                cmd.conn_timings,
                                                cmd.reply,
                                            ));
                                        }
                                        Err(e) => {
                                            in_flight_drv.fetch_sub(1, Ordering::Relaxed);
                                            let _ = cmd.reply.send(Err(e));
                                        }
                                    }
                                }

                                if !out_buf.is_empty() {
                                    let write_res = self.stream.write_all(&out_buf).await;
                                    let flush_res = if write_res.is_ok() {
                                        self.stream.flush().await
                                    } else {
                                        Ok(())
                                    };
                                    let last_sent = mono_now_ns();
                                    let started_utc = Utc::now();
                                    let exchange_start = Instant::now();

                                    if let Err(e) = write_res.and(flush_res) {
                                        healthy_drv.store(false, Ordering::Relaxed);
                                        let msg = format!("H2 multiplex write failed: {e}");
                                        for (_, _, _, _, _, _, reply) in staged_entries {
                                            in_flight_drv.fetch_sub(1, Ordering::Relaxed);
                                            let _ = reply.send(Err(EngineError::ConnectionClosed(msg.clone())));
                                        }
                                        fail_all_mux(&mut pending, &mut responders, &in_flight_drv, &msg);
                                        break;
                                    }

                                    for (stream_id, opts, sent_request, req_body_len, connection_reused, conn_timings, reply) in staged_entries {
                                        let raw_wire_capture = opts.capture_raw_wire.then(BytesMut::new);
                                        pending.insert(
                                            stream_id,
                                            PendingStreamState {
                                                stream_id,
                                                opts,
                                                sent_request,
                                                req_body_len,
                                                started_utc,
                                                exchange_start,
                                                write_started_mono_ns: write_started,
                                                last_byte_sent_mono_ns: last_sent,
                                                first_byte_recv_mono_ns: None,
                                                headers_done_mono_ns: None,
                                                conn_timings,
                                                connection_reused,
                                                raw_wire_capture,
                                                header_block_buf: BytesMut::new(),
                                                awaiting_continuation: false,
                                                headers_complete: false,
                                                status_code: None,
                                                raw_status_line: Bytes::new(),
                                                headers: Vec::new(),
                                                trailers: Vec::new(),
                                                response_header_bytes: 0,
                                                content_type_norm: None,
                                                content_encoding: None,
                                                redirect_location: None,
                                                body_collector: None,
                                                stream_recv_unacked: 0,
                                                anomalies: Vec::new(),
                                                done: false,
                                                rst_error: None,
                                                refused: false,
                                            },
                                        );
                                        responders.insert(stream_id, reply);
                                    }
                                }
                            }
                            None => {
                                rx_open = false;
                            }
                        }
                    }
                    read_res = self.stream.read(&mut tmp) => {
                        match read_res {
                            Ok(0) => {
                                healthy_drv.store(false, Ordering::Relaxed);
                                fail_all_mux(
                                    &mut pending,
                                    &mut responders,
                                    &in_flight_drv,
                                    "peer closed HTTP/2 connection",
                                );
                                break;
                            }
                            Ok(n) => {
                                self.read_buf.extend_from_slice(&tmp[..n]);
                            }
                            Err(e) => {
                                healthy_drv.store(false, Ordering::Relaxed);
                                fail_all_mux(
                                    &mut pending,
                                    &mut responders,
                                    &in_flight_drv,
                                    &format!("HTTP/2 read error: {e}"),
                                );
                                break;
                            }
                        }
                    }
                }
            }
            healthy_drv.store(false, Ordering::Relaxed);
            // Nothing was sent for the requests that are still in the queue.
            rx.close();
            while let Some(cmd) = rx.recv().await {
                in_flight_drv.fetch_sub(1, Ordering::Relaxed);
                let _ = cmd.reply.send(Err(EngineError::NotProcessed(
                    "HTTP/2 connection closed before the request was sent".into(),
                )));
            }
        });

        H2MultiplexClient {
            tx,
            healthy,
            in_flight,
        }
    }
}

fn flush_completed_mux(
    pending: &mut HashMap<u32, PendingStreamState>,
    responders: &mut HashMap<u32, oneshot::Sender<Result<H2ExchangeOutput, EngineError>>>,
    in_flight: &AtomicUsize,
) {
    let finished: Vec<u32> = pending
        .iter()
        .filter_map(|(&sid, st)| st.done.then_some(sid))
        .collect();
    for sid in finished {
        if let Some(st) = pending.remove(&sid) {
            in_flight.fetch_sub(1, Ordering::Relaxed);
            if let Some(tx) = responders.remove(&sid) {
                let _ = tx.send(st.into_output());
            }
        }
    }
}

fn fail_all_mux(
    pending: &mut HashMap<u32, PendingStreamState>,
    responders: &mut HashMap<u32, oneshot::Sender<Result<H2ExchangeOutput, EngineError>>>,
    in_flight: &AtomicUsize,
    msg: &str,
) {
    let count = responders.len();
    pending.clear();
    for (_, tx) in responders.drain() {
        let _ = tx.send(Err(EngineError::ConnectionClosed(msg.to_string())));
    }
    if count > 0 {
        in_flight.fetch_sub(count, Ordering::Relaxed);
    }
}
