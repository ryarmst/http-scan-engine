use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use engine_core::{
    hash_header_names, normalize_content_type, EngineError,
    ExchangeMetrics, ParseAnomaly, RequestOptions, SentRequest, Target, TimingReport, WireRequest,
    WireResponse,
};
use engine_transport::{mono_now_ns, InstrumentedStream, UpgradedStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::codec::{serialize_request, try_parse_head, BodyFraming, ChunkStep, ChunkedDecoder};
use engine_core::BodyCollector;

/// Result of executing one HTTP/1.x exchange on an `H1Connection`.
pub struct H1ExchangeOutput {
    pub sent_request: SentRequest,
    pub response: WireResponse,
    pub metrics: ExchangeMetrics,
    pub keep_alive: bool,
    pub is_upgrade: bool,
}

/// Persistent buffered HTTP/1.x connection wrapping an `InstrumentedStream`.
/// Retains unread buffer bytes across pipelined responses and protocol upgrades.
pub struct H1Connection {
    stream: InstrumentedStream,
    read_buf: BytesMut,
    closed: bool,
}

impl H1Connection {
    pub fn new(stream: InstrumentedStream) -> Self {
        Self {
            stream,
            read_buf: BytesMut::with_capacity(8192),
            closed: false,
        }
    }

    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Whether another request can be sent. It can't if the server has closed the connection, or if
    /// there is data left that would be taken for the next response, such as an unasked-for `408`.
    pub fn is_reusable(&mut self) -> bool {
        !self.closed && self.read_buf.is_empty() && self.stream.is_quiet()
    }

    pub fn stream(&self) -> &InstrumentedStream {
        &self.stream
    }

    pub fn stream_mut(&mut self) -> &mut InstrumentedStream {
        &mut self.stream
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
            .map_err(|e| EngineError::Transport(format!("write_raw failed: {e}")))
    }

    pub async fn flush(&mut self) -> Result<(), EngineError> {
        self.stream
            .flush()
            .await
            .map_err(|e| EngineError::Transport(format!("flush failed: {e}")))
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
                detail: "read_raw timed out".into(),
            })?
            .map_err(|e| EngineError::Transport(format!("read_raw failed: {e}")))?;
        if n == 0 {
            self.closed = true;
        }
        Ok(n)
    }

    /// Consume this HTTP/1.x connection after a `101 Switching Protocols` response,
    /// preserving any already-buffered post-header bytes for `engine-ws` / `h2c`.
    pub fn into_upgraded(self, response: WireResponse) -> UpgradedStream {
        UpgradedStream {
            stream: self.stream,
            leftover: self.read_buf.freeze(),
            response,
        }
    }

    /// Execute a single HTTP/1.x request-response exchange on this connection.
    pub async fn send_request(
        &mut self,
        req: &WireRequest,
        target: &Target,
        opts: &RequestOptions,
        connection_reused: bool,
        conn_timings: ConnTimings,
    ) -> Result<H1ExchangeOutput, EngineError> {
        let wire = serialize_request(req, target)?;
        let sent_request = SentRequest::from_wire(req.clone(), &wire, opts.capture_raw_wire);
        let req_body_len = request_body_len(req);
        let started_utc = chrono::Utc::now();
        let exchange_start = Instant::now();

        self.stream.reset_exchange_metrics();
        tokio::time::timeout(opts.timeouts.total, async {
            self.stream
                .write_all(&wire)
                .await
                .map_err(|e| EngineError::Transport(format!("request write failed: {e}")))?;
            self.stream
                .flush()
                .await
                .map_err(|e| EngineError::Transport(format!("request flush failed: {e}")))?;
            self.read_response_internal(
                req.is_head(),
                sent_request,
                req_body_len,
                opts,
                connection_reused,
                started_utc,
                exchange_start,
                conn_timings,
            )
            .await
        })
        .await
        .map_err(|_| EngineError::Timeout {
            stage: "total",
            detail: "HTTP/1.x exchange exceeded total timeout".into(),
        })?
    }

    /// Stage the prefix bytes of a last-byte-sync request without finishing it.
    pub async fn stage_prefix(&mut self, prefix: &[u8]) -> Result<(), EngineError> {
        self.stream.reset_exchange_metrics();
        if !prefix.is_empty() {
            self.stream
                .write_all(prefix)
                .await
                .map_err(|e| EngineError::Transport(format!("stage_prefix write failed: {e}")))?;
            self.stream
                .flush()
                .await
                .map_err(|e| EngineError::Transport(format!("stage_prefix flush failed: {e}")))?;
        }
        Ok(())
    }

    /// Release the final withheld tail bytes and read the resulting HTTP/1.x response.
    pub async fn release_tail_and_read(
        &mut self,
        tail: &[u8],
        full_wire: &Bytes,
        req: &WireRequest,
        opts: &RequestOptions,
        connection_reused: bool,
        conn_timings: ConnTimings,
    ) -> Result<H1ExchangeOutput, EngineError> {
        let sent_request = SentRequest::from_wire(req.clone(), full_wire, opts.capture_raw_wire);
        let req_body_len = request_body_len(req);
        let started_utc = chrono::Utc::now();
        let exchange_start = Instant::now();

        tokio::time::timeout(opts.timeouts.total, async {
            if !tail.is_empty() {
                self.stream
                    .write_all(tail)
                    .await
                    .map_err(|e| EngineError::Transport(format!("release tail write failed: {e}")))?;
                self.stream
                    .flush()
                    .await
                    .map_err(|e| EngineError::Transport(format!("release tail flush failed: {e}")))?;
            }
            self.read_response_internal(
                req.is_head(),
                sent_request,
                req_body_len,
                opts,
                connection_reused,
                started_utc,
                exchange_start,
                conn_timings,
            )
            .await
        })
        .await
        .map_err(|_| EngineError::Timeout {
            stage: "total",
            detail: "last-byte-sync exchange exceeded total timeout".into(),
        })?
    }

    /// Send multiple HTTP/1.1 requests back-to-back without waiting between writes (pipelining),
    /// then read responses sequentially from the shared buffered stream.
    pub async fn send_pipelined(
        &mut self,
        reqs: &[WireRequest],
        target: &Target,
        opts: &RequestOptions,
        connection_reused: bool,
        conn_timings: ConnTimings,
    ) -> Result<Vec<H1ExchangeOutput>, EngineError> {
        let mut serialized = Vec::with_capacity(reqs.len());
        let mut combined = BytesMut::new();
        for req in reqs {
            let wire = serialize_request(req, target)?;
            combined.extend_from_slice(&wire);
            serialized.push((req, wire));
        }

        let started_utc = chrono::Utc::now();
        let exchange_start = Instant::now();
        self.stream.reset_exchange_metrics();
        self.stream
            .write_all(&combined)
            .await
            .map_err(|e| EngineError::Transport(format!("pipelined write failed: {e}")))?;
        self.stream
            .flush()
            .await
            .map_err(|e| EngineError::Transport(format!("pipelined flush failed: {e}")))?;

        let mut results = Vec::with_capacity(reqs.len());
        for (idx, (req, wire)) in serialized.into_iter().enumerate() {
            let sent = SentRequest::from_wire(req.clone(), &wire, opts.capture_raw_wire);
            let req_body_len = request_body_len(req);
            let res = self
                .read_response_internal(
                    req.is_head(),
                    sent,
                    req_body_len,
                    opts,
                    connection_reused || idx > 0,
                    started_utc,
                    exchange_start,
                    if idx == 0 {
                        conn_timings
                    } else {
                        ConnTimings::default()
                    },
                )
                .await?;
            let can_continue = res.keep_alive && !self.closed;
            results.push(res);
            if !can_continue {
                break;
            }
        }
        Ok(results)
    }

    #[allow(clippy::too_many_arguments)]
    async fn read_response_internal(
        &mut self,
        is_head_request: bool,
        sent_request: SentRequest,
        req_body_len: u64,
        opts: &RequestOptions,
        connection_reused: bool,
        started_utc: chrono::DateTime<chrono::Utc>,
        exchange_start: Instant,
        conn_timings: ConnTimings,
    ) -> Result<H1ExchangeOutput, EngineError> {
        let mut raw_wire_capture = opts.capture_raw_wire.then(BytesMut::new);
        // 1. Read response headers, skipping interim 1xx responses (e.g. 100 Continue, 103 Early Hints)
        //    while returning immediately on 101 Switching Protocols.
        let mut response_header_bytes = 0u64;
        let parsed = loop {
            let candidate = loop {
                if let Some(parsed) = try_parse_head(&self.read_buf, is_head_request)? {
                    break parsed;
                }
                let n = self.fill_read_buf(opts.timeouts.read).await?;
                if n == 0 {
                    if self.read_buf.is_empty() {
                        return Err(EngineError::ConnectionClosed(
                            "server closed connection before sending response".into(),
                        ));
                    }
                    return Err(EngineError::Parse(
                        "EOF received before HTTP/1.x response headers completed".into(),
                    ));
                }
            };

            let header_bytes = self.read_buf.split_to(candidate.header_end_offset);
            response_header_bytes += header_bytes.len() as u64;
            if let Some(cap) = &mut raw_wire_capture {
                cap.extend_from_slice(&header_bytes);
            }

            let is_interim_non_upgrade = matches!(candidate.status_code, Some(100) | Some(102..=199));
            if !is_interim_non_upgrade {
                break candidate;
            }
        };

        let headers_done_mono_ns = mono_now_ns();

        let content_type_raw = parsed
            .headers
            .iter()
            .find(|h| h.name_eq_ignore_ascii_case(b"content-type"))
            .map(|h| h.value_str_lossy().into_owned());
        let content_type_norm = content_type_raw.as_deref().map(normalize_content_type);
        let content_encoding = parsed
            .headers
            .iter()
            .find(|h| h.name_eq_ignore_ascii_case(b"content-encoding"))
            .map(|h| h.value_str_lossy().trim().to_ascii_lowercase());
        let redirect_location = parsed
            .headers
            .iter()
            .find(|h| h.name_eq_ignore_ascii_case(b"location"))
            .map(|h| h.value_str_lossy().trim().to_string());

        let max_store = opts.max_response_body_bytes.unwrap_or(256 * 1024);
        let max_decoded = opts.max_decoded_body_bytes.unwrap_or(16 * 1024 * 1024);
        let mut collector = BodyCollector::new(content_encoding.clone(), max_store, max_decoded);
        let mut trailers = Vec::new();
        let mut anomalies = parsed.anomalies;

        // 2. Read body according to framing.
        match parsed.framing {
            BodyFraming::None => {}
            BodyFraming::ContentLength(mut remaining) => {
                let expected = remaining;
                let mut got = 0u64;
                while remaining > 0 {
                    if self.read_buf.is_empty() {
                        let n = self.fill_read_buf(opts.timeouts.read).await?;
                        if n == 0 {
                            anomalies.push(ParseAnomaly::PrematureEof {
                                expected_bytes: Some(expected),
                                received_bytes: got,
                            });
                            break;
                        }
                    }
                    let take = (remaining as usize).min(self.read_buf.len());
                    let chunk = self.read_buf.split_to(take);
                    if let Some(cap) = &mut raw_wire_capture {
                        cap.extend_from_slice(&chunk);
                    }
                    collector.push_wire_chunk(&chunk);
                    remaining -= take as u64;
                    got += take as u64;
                }
            }
            BodyFraming::Chunked => {
                let mut decoder = ChunkedDecoder::new();
                loop {
                    let before_len = self.read_buf.len();
                    let snapshot_prefix = raw_wire_capture.as_ref().map(|_| self.read_buf.clone());
                    let step = decoder.decode(&mut self.read_buf)?;
                    if let (Some(cap), Some(snap)) = (&mut raw_wire_capture, snapshot_prefix) {
                        let consumed = before_len - self.read_buf.len();
                        cap.extend_from_slice(&snap[..consumed]);
                    }
                    match step {
                        ChunkStep::NeedMore => {
                            let n = self.fill_read_buf(opts.timeouts.read).await?;
                            if n == 0 {
                                anomalies.push(ParseAnomaly::PrematureEof {
                                    expected_bytes: None,
                                    received_bytes: 0,
                                });
                                break;
                            }
                        }
                        ChunkStep::Data(data) => {
                            collector.push_wire_chunk(&data);
                        }
                        ChunkStep::Done {
                            trailers: t,
                            anomalies: ca,
                        } => {
                            trailers = t;
                            anomalies.extend(ca);
                            break;
                        }
                    }
                }
            }
            BodyFraming::CloseDelimited => {
                loop {
                    if !self.read_buf.is_empty() {
                        let chunk = self.read_buf.split();
                        if let Some(cap) = &mut raw_wire_capture {
                            cap.extend_from_slice(&chunk);
                        }
                        collector.push_wire_chunk(&chunk);
                    }
                    let n = self.fill_read_buf(opts.timeouts.read).await?;
                    if n == 0 {
                        break;
                    }
                }
            }
        }

        let completed_mono_ns = mono_now_ns();
        let io = self.stream.io_metrics();
        let collected = collector.finalize(content_type_norm.as_deref());
        anomalies.extend(collected.anomalies);

        let write_started = io.write_started_mono_ns.unwrap_or(completed_mono_ns);
        let last_byte_sent = io.last_byte_sent_mono_ns.unwrap_or(write_started);
        let first_byte_recv = io.first_byte_recv_mono_ns;

        let ttfb = first_byte_recv.map(|fb| Duration::from_nanos(fb.saturating_sub(last_byte_sent)));
        let headers_read =
            first_byte_recv.map(|fb| Duration::from_nanos(headers_done_mono_ns.saturating_sub(fb)));
        let body_read = Some(Duration::from_nanos(
            completed_mono_ns.saturating_sub(headers_done_mono_ns),
        ));

        let timings = TimingReport {
            started_at_utc: started_utc,
            write_started_mono_ns: write_started,
            last_byte_sent_mono_ns: last_byte_sent,
            first_byte_recv_mono_ns: first_byte_recv,
            completed_mono_ns,
            queue_wait: conn_timings.queue_wait,
            dns: conn_timings.dns,
            tcp_connect: conn_timings.tcp_connect,
            tls_handshake: conn_timings.tls_handshake,
            send: Duration::from_nanos(last_byte_sent.saturating_sub(write_started)),
            ttfb,
            headers_read,
            body_read,
            total: exchange_start.elapsed(),
        };

        let header_names_hash = hash_header_names(&parsed.headers);

        let response = WireResponse {
            protocol: parsed.protocol,
            status_code: parsed.status_code,
            raw_status_line: parsed.raw_status_line,
            headers: parsed.headers,
            body: collected.stored_body,
            trailers,
            raw_wire: raw_wire_capture.map(|b| b.freeze()),
            anomalies,
        };

        let metrics = ExchangeMetrics {
            status_code: response.status_code,
            protocol: response.protocol,
            connection_reused,
            redirect_location,
            redirect_refused: None,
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
            structure_hash: collected.structure_hash,
            anomaly_count: response.anomalies.len() as u16,
            body_truncated: collected.truncated,
            request_body_truncated: false,
        };

        let keep_alive = parsed.keep_alive && !self.closed && !parsed.is_upgrade;
        Ok(H1ExchangeOutput {
            sent_request,
            response,
            metrics,
            keep_alive,
            is_upgrade: parsed.is_upgrade,
        })
    }

    async fn fill_read_buf(&mut self, read_timeout: Duration) -> Result<usize, EngineError> {
        let mut tmp = [0u8; 8192];
        let n = tokio::time::timeout(read_timeout, self.stream.read(&mut tmp))
            .await
            .map_err(|_| EngineError::Timeout {
                stage: "read",
                detail: "HTTP/1.x response read timed out".into(),
            })?
            // Such as a reset. The server has the request by now.
            .map_err(|e| EngineError::ConnectionClosed(format!("response read failed: {e}")))?;
        if n == 0 {
            self.closed = true;
        } else {
            self.read_buf.extend_from_slice(&tmp[..n]);
        }
        Ok(n)
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct ConnTimings {
    pub queue_wait: Duration,
    pub dns: Option<Duration>,
    pub tcp_connect: Option<Duration>,
    pub tls_handshake: Option<Duration>,
}

fn request_body_len(req: &WireRequest) -> u64 {
    match req {
        WireRequest::Structured { body, .. } => body.len() as u64,
        WireRequest::RawBytes { bytes } => bytes
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|pos| (bytes.len() - pos - 4) as u64)
            .unwrap_or(0),
        WireRequest::RawFrames { .. } => 0,
    }
}
