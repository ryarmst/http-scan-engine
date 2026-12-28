use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use engine_core::{
    Attribution, ConnectionId, ConnectionMetadata, EngineError, ExchangeId, ExchangeRecord,
    Protocol, RequestOptions, ScopeGuardrail, Target, WireRequest, WireResponse,
};
use engine_h1::{ConnTimings, H1Connection};
use engine_h2::{H2ConnTimings, H2Connection};
use engine_h3::{H3ConnTimings, QuinnH3Connection};
use engine_transport::UpgradedStream;

/// Dedicated, pinned connection for multi-request sequences, pipelining, upgrades,
/// and low-level raw socket escape hatches.
#[async_trait]
pub trait PinnedConnection: Send {
    fn id(&self) -> ConnectionId;
    fn protocol(&self) -> Protocol;
    fn metadata(&self) -> &ConnectionMetadata;

    /// Send a structured or raw request on this exact connection.
    async fn send(
        &mut self,
        req: WireRequest,
        opts: RequestOptions,
    ) -> Result<ExchangeRecord, EngineError>;

    /// Send multiple HTTP/1.1 requests back-to-back without waiting for responses (pipelining).
    async fn send_pipelined(
        &mut self,
        reqs: Vec<WireRequest>,
        opts: RequestOptions,
    ) -> Result<Vec<ExchangeRecord>, EngineError>;

    /// Low-level escape hatches for manual byte pacing, partial writes, or custom protocols.
    async fn write_raw(&mut self, bytes: &[u8]) -> Result<(), EngineError>;
    async fn flush(&mut self) -> Result<(), EngineError>;
    async fn read_raw(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize, EngineError>;
    async fn set_nodelay(&mut self, enabled: bool) -> Result<(), EngineError>;
    async fn set_cork(&mut self, enabled: bool) -> Result<(), EngineError>;

    /// Upgrade handoff (e.g., after HTTP 101 Switching Protocols) for future `engine-ws` / `h2c`.
    async fn into_upgraded_stream(self: Box<Self>) -> Result<UpgradedStream, EngineError>;
}

pub struct H1PinnedConnection {
    target: Target,
    conn: H1Connection,
    meta: ConnectionMetadata,
    initial_timings: Option<ConnTimings>,
    guardrail: ScopeGuardrail,
    seq: AtomicU64,
    last_upgrade_response: Option<WireResponse>,
}

impl H1PinnedConnection {
    pub fn new(
        target: Target,
        conn: H1Connection,
        meta: ConnectionMetadata,
        initial_timings: ConnTimings,
        guardrail: ScopeGuardrail,
    ) -> Self {
        Self {
            target,
            conn,
            meta,
            initial_timings: Some(initial_timings),
            guardrail,
            seq: AtomicU64::new(0),
            last_upgrade_response: None,
        }
    }

    fn effective_url(&self, req: &WireRequest) -> String {
        let path = req
            .target_bytes()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_else(|| "/".to_string());
        if path.starts_with("http://") || path.starts_with("https://") {
            path
        } else if path.starts_with('/') {
            format!("{}{}", self.target.origin_url(), path)
        } else {
            format!("{}/{}", self.target.origin_url(), path)
        }
    }
}

#[async_trait]
impl PinnedConnection for H1PinnedConnection {
    fn id(&self) -> ConnectionId {
        self.meta.connection_id
    }

    fn protocol(&self) -> Protocol {
        self.meta.protocol
    }

    fn metadata(&self) -> &ConnectionMetadata {
        &self.meta
    }

    async fn send(
        &mut self,
        req: WireRequest,
        opts: RequestOptions,
    ) -> Result<ExchangeRecord, EngineError> {
        let url = self.effective_url(&req);
        self.guardrail
            .check_url_and_safety(&url, opts.safety_class)?;

        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let reused = seq > 0;
        let conn_timings = self.initial_timings.take().unwrap_or_default();

        let out = self
            .conn
            .send_request(&req, &self.target, &opts, reused, conn_timings)
            .await?;

        if out.is_upgrade {
            self.last_upgrade_response = Some(out.response.clone());
        }

        let mut meta = self.meta.clone();
        meta.reused = reused;

        Ok(ExchangeRecord {
            exchange_id: ExchangeId::new(),
            job_id: None,
            batch_id: None,
            session_slot: opts.session_slot,
            sequence: seq,
            attribution: Attribution::default(),
            applied_payloads: Vec::new(),
            target: self.target.clone(),
            request: out.sent_request,
            response: Some(out.response),
            error: None,
            resent: false,
            connection: meta,
            metrics: out.metrics,
            trigger_hits: Vec::new(),
        })
    }

    async fn send_pipelined(
        &mut self,
        reqs: Vec<WireRequest>,
        opts: RequestOptions,
    ) -> Result<Vec<ExchangeRecord>, EngineError> {
        for req in &reqs {
            let url = self.effective_url(req);
            self.guardrail
                .check_url_and_safety(&url, opts.safety_class)?;
        }

        let base_seq = self.seq.fetch_add(reqs.len() as u64, Ordering::Relaxed);
        let reused = base_seq > 0;
        let conn_timings = self.initial_timings.take().unwrap_or_default();

        let outputs = self
            .conn
            .send_pipelined(&reqs, &self.target, &opts, reused, conn_timings)
            .await?;

        let mut records = Vec::with_capacity(outputs.len());
        for (i, out) in outputs.into_iter().enumerate() {
            if out.is_upgrade {
                self.last_upgrade_response = Some(out.response.clone());
            }
            let mut meta = self.meta.clone();
            meta.reused = reused || i > 0;
            records.push(ExchangeRecord {
                exchange_id: ExchangeId::new(),
                job_id: None,
                batch_id: None,
                session_slot: opts.session_slot.clone(),
                sequence: base_seq + i as u64,
                attribution: Attribution::default(),
                applied_payloads: Vec::new(),
                target: self.target.clone(),
                request: out.sent_request,
                response: Some(out.response),
                error: None,
                resent: false,
                connection: meta,
                metrics: out.metrics,
                trigger_hits: Vec::new(),
            });
        }
        Ok(records)
    }

    async fn write_raw(&mut self, bytes: &[u8]) -> Result<(), EngineError> {
        self.conn.write_raw(bytes).await
    }

    async fn flush(&mut self) -> Result<(), EngineError> {
        self.conn.flush().await
    }

    async fn read_raw(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize, EngineError> {
        self.conn.read_raw(buf, timeout).await
    }

    async fn set_nodelay(&mut self, enabled: bool) -> Result<(), EngineError> {
        self.conn.set_nodelay(enabled)
    }

    async fn set_cork(&mut self, enabled: bool) -> Result<(), EngineError> {
        self.conn.set_cork(enabled)
    }

    async fn into_upgraded_stream(self: Box<Self>) -> Result<UpgradedStream, EngineError> {
        let resp = self.last_upgrade_response.ok_or_else(|| {
            EngineError::Parse(
                "into_upgraded_stream called without a prior 101 Switching Protocols response".into(),
            )
        })?;
        Ok(self.conn.into_upgraded(resp))
    }
}

/// Pinned HTTP/2 connection supporting ordered requests, `WireRequest::RawFrames`,
/// multiplexed bursts, and raw socket escape hatches.
pub struct H2PinnedConnection {
    target: Target,
    conn: H2Connection,
    meta: ConnectionMetadata,
    initial_timings: Option<H2ConnTimings>,
    guardrail: ScopeGuardrail,
    seq: AtomicU64,
}

impl H2PinnedConnection {
    pub fn new(
        target: Target,
        conn: H2Connection,
        meta: ConnectionMetadata,
        initial_timings: H2ConnTimings,
        guardrail: ScopeGuardrail,
    ) -> Self {
        Self {
            target,
            conn,
            meta,
            initial_timings: Some(initial_timings),
            guardrail,
            seq: AtomicU64::new(0),
        }
    }

    fn effective_url(&self, req: &WireRequest) -> String {
        let path = req
            .target_bytes()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_else(|| "/".to_string());
        if path.starts_with("http://") || path.starts_with("https://") {
            path
        } else if path.starts_with('/') {
            format!("{}{}", self.target.origin_url(), path)
        } else {
            format!("{}/{}", self.target.origin_url(), path)
        }
    }
}

#[async_trait]
impl PinnedConnection for H2PinnedConnection {
    fn id(&self) -> ConnectionId {
        self.meta.connection_id
    }

    fn protocol(&self) -> Protocol {
        Protocol::Http2
    }

    fn metadata(&self) -> &ConnectionMetadata {
        &self.meta
    }

    async fn send(
        &mut self,
        req: WireRequest,
        opts: RequestOptions,
    ) -> Result<ExchangeRecord, EngineError> {
        let url = self.effective_url(&req);
        self.guardrail
            .check_url_and_safety(&url, opts.safety_class)?;

        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let reused = seq > 0;
        let conn_timings = self.initial_timings.take().unwrap_or_default();

        let out = self
            .conn
            .send_request(&req, &self.target, &opts, reused, conn_timings)
            .await?;

        let mut meta = self.meta.clone();
        meta.reused = reused;
        meta.stream_id = Some(out.stream_id as u64);

        Ok(ExchangeRecord {
            exchange_id: ExchangeId::new(),
            job_id: None,
            batch_id: None,
            session_slot: opts.session_slot,
            sequence: seq,
            attribution: Attribution::default(),
            applied_payloads: Vec::new(),
            target: self.target.clone(),
            request: out.sent_request,
            response: Some(out.response),
            error: None,
            resent: false,
            connection: meta,
            metrics: out.metrics,
            trigger_hits: Vec::new(),
        })
    }

    async fn send_pipelined(
        &mut self,
        reqs: Vec<WireRequest>,
        opts: RequestOptions,
    ) -> Result<Vec<ExchangeRecord>, EngineError> {
        for req in &reqs {
            let url = self.effective_url(req);
            self.guardrail
                .check_url_and_safety(&url, opts.safety_class)?;
        }

        let base_seq = self.seq.fetch_add(reqs.len() as u64, Ordering::Relaxed);
        let conn_timings = self.initial_timings.take().unwrap_or_default();
        let items: Vec<(WireRequest, Target, RequestOptions)> = reqs
            .into_iter()
            .map(|r| (r, self.target.clone(), opts.clone()))
            .collect();

        let staged = self.conn.stage_single_packet(&items, 1, false).await?;
        let outputs = self
            .conn
            .release_single_packet(staged, false, conn_timings)
            .await?;

        let mut records = Vec::with_capacity(outputs.len());
        for (i, out_res) in outputs.into_iter().enumerate() {
            let out = out_res?;
            let mut meta = self.meta.clone();
            meta.reused = base_seq > 0 || i > 0;
            meta.stream_id = Some(out.stream_id as u64);
            records.push(ExchangeRecord {
                exchange_id: ExchangeId::new(),
                job_id: None,
                batch_id: None,
                session_slot: opts.session_slot.clone(),
                sequence: base_seq + i as u64,
                attribution: Attribution::default(),
                applied_payloads: Vec::new(),
                target: self.target.clone(),
                request: out.sent_request,
                response: Some(out.response),
                error: None,
                resent: false,
                connection: meta,
                metrics: out.metrics,
                trigger_hits: Vec::new(),
            });
        }
        Ok(records)
    }

    async fn write_raw(&mut self, bytes: &[u8]) -> Result<(), EngineError> {
        self.conn.write_raw(bytes).await
    }

    async fn flush(&mut self) -> Result<(), EngineError> {
        self.conn.flush().await
    }

    async fn read_raw(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize, EngineError> {
        self.conn.read_raw(buf, timeout).await
    }

    async fn set_nodelay(&mut self, enabled: bool) -> Result<(), EngineError> {
        self.conn.set_nodelay(enabled)
    }

    async fn set_cork(&mut self, enabled: bool) -> Result<(), EngineError> {
        self.conn.set_cork(enabled)
    }

    async fn into_upgraded_stream(self: Box<Self>) -> Result<UpgradedStream, EngineError> {
        Err(EngineError::UnsupportedProtocol(
            "HTTP/1.1 101 upgrade handoff is not applicable to HTTP/2 connections".into(),
        ))
    }
}

/// Pinned QUIC + HTTP/3 connection supporting sequential/concurrent streams and QUIC DATAGRAMs
/// (`write_raw` sends a QUIC DATAGRAM, `read_raw` receives a QUIC DATAGRAM).
pub struct H3PinnedConnection {
    target: Target,
    conn: QuinnH3Connection,
    meta: ConnectionMetadata,
    initial_timings: Option<H3ConnTimings>,
    guardrail: ScopeGuardrail,
    seq: AtomicU64,
}

impl H3PinnedConnection {
    pub fn new(
        target: Target,
        conn: QuinnH3Connection,
        meta: ConnectionMetadata,
        initial_timings: H3ConnTimings,
        guardrail: ScopeGuardrail,
    ) -> Self {
        Self {
            target,
            conn,
            meta,
            initial_timings: Some(initial_timings),
            guardrail,
            seq: AtomicU64::new(0),
        }
    }

    fn effective_url(&self, req: &WireRequest) -> String {
        let path = req
            .target_bytes()
            .map(|b| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_else(|| "/".to_string());
        if path.starts_with("http://") || path.starts_with("https://") {
            path
        } else if path.starts_with('/') {
            format!("{}{}", self.target.origin_url(), path)
        } else {
            format!("{}/{}", self.target.origin_url(), path)
        }
    }
}

#[async_trait]
impl PinnedConnection for H3PinnedConnection {
    fn id(&self) -> ConnectionId {
        self.meta.connection_id
    }

    fn protocol(&self) -> Protocol {
        Protocol::Http3
    }

    fn metadata(&self) -> &ConnectionMetadata {
        &self.meta
    }

    async fn send(
        &mut self,
        mut req: WireRequest,
        opts: RequestOptions,
    ) -> Result<ExchangeRecord, EngineError> {
        let url = self.effective_url(&req);
        self.guardrail
            .check_url_and_safety(&url, opts.safety_class)?;

        if let Some(fp) = &opts.client_fingerprint {
            req.apply_header_order(&fp.default_header_order);
        }

        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let reused = seq > 0;
        let conn_timings = self.initial_timings.take().unwrap_or_default();

        let out = self
            .conn
            .send_request(&req, &self.target, &opts, reused, conn_timings)
            .await?;

        let mut meta = self.meta.clone();
        meta.reused = reused;
        meta.stream_id = Some(out.stream_id);

        Ok(ExchangeRecord {
            exchange_id: ExchangeId::new(),
            job_id: None,
            batch_id: None,
            session_slot: opts.session_slot.clone(),
            sequence: seq,
            attribution: Attribution::default(),
            applied_payloads: Vec::new(),
            target: self.target.clone(),
            request: out.sent_request,
            response: Some(out.response),
            error: None,
            resent: false,
            connection: meta,
            metrics: out.metrics,
            trigger_hits: Vec::new(),
        })
    }

    async fn send_pipelined(
        &mut self,
        reqs: Vec<WireRequest>,
        opts: RequestOptions,
    ) -> Result<Vec<ExchangeRecord>, EngineError> {
        for r in &reqs {
            let url = self.effective_url(r);
            self.guardrail
                .check_url_and_safety(&url, opts.safety_class)?;
        }

        let base_seq = self.seq.fetch_add(reqs.len() as u64, Ordering::Relaxed);
        let conn_timings = self.initial_timings.take().unwrap_or_default();
        let items: Vec<(WireRequest, Target, RequestOptions)> = reqs
            .into_iter()
            .map(|mut r| {
                if let Some(fp) = &opts.client_fingerprint {
                    r.apply_header_order(&fp.default_header_order);
                }
                (r, self.target.clone(), opts.clone())
            })
            .collect();

        let staged = self.conn.stage_burst(&items).await?;
        let outputs = self.conn.release_burst(staged, conn_timings).await;

        let mut records = Vec::with_capacity(outputs.len());
        for (i, out_res) in outputs.into_iter().enumerate() {
            let out = out_res?;
            let mut meta = self.meta.clone();
            meta.reused = base_seq > 0 || i > 0;
            meta.stream_id = Some(out.stream_id);
            records.push(ExchangeRecord {
                exchange_id: ExchangeId::new(),
                job_id: None,
                batch_id: None,
                session_slot: opts.session_slot.clone(),
                sequence: base_seq + i as u64,
                attribution: Attribution::default(),
                applied_payloads: Vec::new(),
                target: self.target.clone(),
                request: out.sent_request,
                response: Some(out.response),
                error: None,
                resent: false,
                connection: meta,
                metrics: out.metrics,
                trigger_hits: Vec::new(),
            });
        }
        Ok(records)
    }

    /// Sends an RFC 9221 QUIC DATAGRAM over the pinned HTTP/3 connection.
    async fn write_raw(&mut self, bytes: &[u8]) -> Result<(), EngineError> {
        self.conn
            .send_datagram(bytes::Bytes::copy_from_slice(bytes))
    }

    async fn flush(&mut self) -> Result<(), EngineError> {
        Ok(())
    }

    /// Reads the next incoming RFC 9221 QUIC DATAGRAM into `buf`.
    async fn read_raw(&mut self, buf: &mut [u8], timeout: Duration) -> Result<usize, EngineError> {
        let dgram = self.conn.read_datagram(timeout).await?;
        let n = dgram.len().min(buf.len());
        buf[..n].copy_from_slice(&dgram[..n]);
        Ok(n)
    }

    async fn set_nodelay(&mut self, _enabled: bool) -> Result<(), EngineError> {
        Ok(())
    }

    async fn set_cork(&mut self, _enabled: bool) -> Result<(), EngineError> {
        Ok(())
    }

    async fn into_upgraded_stream(self: Box<Self>) -> Result<UpgradedStream, EngineError> {
        Err(EngineError::UnsupportedProtocol(
            "HTTP/1.1 101 upgrade handoff is not applicable to HTTP/3 connections".into(),
        ))
    }
}
