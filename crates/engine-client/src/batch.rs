use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use engine_core::{
    apply_derived_fields, BatchId, BatchItemId, BatchPrepareReport, BatchResult, ConnectOptions,
    ConnectionId, ConnectionMetadata, EngineError, ExchangeError, ExchangeId, ExchangeMetrics,
    ExchangeRecord, Http2Profile, MaterializeContext, Protocol, ProtocolPreference, RequestPlan,
    Scheme, ScopeGuardrail, SentRequest, SyncStrategy, WireRequest,
};
use engine_h1::{serialize_request, split_tail, ConnTimings, H1Connection};
use engine_h2::{H2ConnTimings, H2Connection, StagedH2Stream};
use engine_h3::{H3ConnTimings, QuinnH3Connection, StagedH3Stream};
use engine_transport::TransportConnector;
use tokio::sync::{Barrier, Semaphore};

use crate::engine::DefaultHttpEngine;
use crate::HttpEngine;

/// Synchronized request batch (Turbo Intruder-style Gate).
#[async_trait]
pub trait RequestBatch: Send {
    fn queue(&mut self, plan: RequestPlan) -> BatchItemId;

    /// Stage connections and prefix bytes/frames up to the synchronization barrier.
    async fn prepare(&mut self) -> Result<BatchPrepareReport, EngineError>;

    /// Release all staged items simultaneously and collect results + timing spread.
    async fn release(self: Box<Self>) -> Result<BatchResult, EngineError>;
}

struct QueuedItem {
    #[allow(dead_code)]
    id: BatchItemId,
    index: usize,
    plan: RequestPlan,
}

struct StagedH1Item {
    index: usize,
    plan: RequestPlan,
    materialized_req: WireRequest,
    full_wire: Bytes,
    tail: Bytes,
    conn: H1Connection,
    meta: ConnectionMetadata,
    conn_timings: ConnTimings,
}

struct StagedH2Batch {
    conn: H2Connection,
    meta: ConnectionMetadata,
    conn_timings: H2ConnTimings,
    plans: Vec<RequestPlan>,
    streams: Vec<StagedH2Stream>,
}

struct StagedH3Batch {
    conn: QuinnH3Connection,
    meta: ConnectionMetadata,
    conn_timings: H3ConnTimings,
    plans: Vec<RequestPlan>,
    streams: Vec<StagedH3Stream>,
}

pub struct DefaultRequestBatch {
    batch_id: BatchId,
    strategy: SyncStrategy,
    engine: DefaultHttpEngine,
    connector: TransportConnector,
    guardrail: ScopeGuardrail,
    queued: Vec<QueuedItem>,
    staged_h1: Option<Vec<StagedH1Item>>,
    staged_h2: Option<StagedH2Batch>,
    staged_h3: Option<StagedH3Batch>,
}

impl DefaultRequestBatch {
    pub fn new(
        strategy: SyncStrategy,
        engine: DefaultHttpEngine,
        connector: TransportConnector,
        guardrail: ScopeGuardrail,
    ) -> Self {
        Self {
            batch_id: BatchId::new(),
            strategy,
            engine,
            connector,
            guardrail,
            queued: Vec::new(),
            staged_h1: None,
            staged_h2: None,
            staged_h3: None,
        }
    }

    fn compute_spreads(exchanges: &[ExchangeRecord]) -> (Duration, Option<Duration>) {
        let mut min_send = u64::MAX;
        let mut max_send = 0u64;
        let mut min_fb = u64::MAX;
        let mut max_fb = 0u64;
        let mut send_count = 0usize;
        let mut fb_count = 0usize;

        for ex in exchanges {
            if ex.error.is_none() {
                let s = ex.metrics.timings.last_byte_sent_mono_ns;
                if s > 0 {
                    min_send = min_send.min(s);
                    max_send = max_send.max(s);
                    send_count += 1;
                }
                if let Some(fb) = ex.metrics.timings.first_byte_recv_mono_ns {
                    min_fb = min_fb.min(fb);
                    max_fb = max_fb.max(fb);
                    fb_count += 1;
                }
            }
        }

        let send_spread = if send_count >= 2 {
            Duration::from_nanos(max_send.saturating_sub(min_send))
        } else {
            Duration::ZERO
        };
        let ttfb_spread = if fb_count >= 2 {
            Some(Duration::from_nanos(max_fb.saturating_sub(min_fb)))
        } else {
            None
        };
        (send_spread, ttfb_spread)
    }
}

#[async_trait]
impl RequestBatch for DefaultRequestBatch {
    fn queue(&mut self, mut plan: RequestPlan) -> BatchItemId {
        self.engine.fill_defaults(&mut plan);
        let id = BatchItemId::new();
        let index = self.queued.len();
        self.queued.push(QueuedItem { id, index, plan });
        id
    }

    async fn prepare(&mut self) -> Result<BatchPrepareReport, EngineError> {
        let start = Instant::now();
        match &self.strategy {
            SyncStrategy::Http2SinglePacket {
                warm_ping,
                final_frame_split_bytes,
                ..
            } => {
                let warm_ping = *warm_ping;
                let split_bytes = *final_frame_split_bytes;
                let items: Vec<QueuedItem> = std::mem::take(&mut self.queued);
                if items.is_empty() {
                    return Ok(BatchPrepareReport {
                        batch_id: self.batch_id,
                        staged_count: 0,
                        prepare_duration: start.elapsed(),
                    });
                }

                // Validate guardrail & materialize derived fields for every item upfront.
                let mut prepared_items = Vec::with_capacity(items.len());
                let mut plans = Vec::with_capacity(items.len());
                for item in items {
                    let mut materialized = if item.plan.derived_fields.is_empty() {
                        item.plan.request.clone()
                    } else {
                        apply_derived_fields(
                            item.plan.request.clone(),
                            &item.plan.derived_fields,
                            &MaterializeContext::default(),
                        )?
                    };
                    // Derived fields can change the address too.
                    self.guardrail
                        .check_url_and_safety(&item.plan.target.url_of(&materialized), item.plan.options.safety_class)?;
                    if let Some(fp) = &item.plan.options.client_fingerprint {
                        materialized.apply_header_order(&fp.default_header_order);
                    }
                    prepared_items.push((
                        materialized,
                        item.plan.target.clone(),
                        item.plan.options.clone(),
                    ));
                    plans.push(item.plan);
                }
                // They go out together or not at all.
                self.guardrail.spend(plans.len() as u64)?;

                // Dial ONE shared HTTP/2 connection using the first item's target & profiles.
                let first = &plans[0];
                let mut dial_target = first.target.clone();
                dial_target.protocol = match dial_target.scheme {
                    Scheme::Https => ProtocolPreference::Http2Only,
                    Scheme::Http => ProtocolPreference::Http2PriorKnowledge,
                };
                let tls_profile = first
                    .options
                    .tls_profile
                    .clone()
                    .or_else(|| first.options.client_fingerprint.as_ref().map(|f| f.tls.clone()));
                let h2_profile = first
                    .options
                    .client_fingerprint
                    .as_ref()
                    .map(|f| f.http2.clone())
                    .unwrap_or_else(Http2Profile::default);

                let connect_opts = ConnectOptions {
                    timeouts: first.options.timeouts.clone(),
                    tls_profile,
                    http2_profile: Some(h2_profile.clone()),
                    http3_profile: None,
                    proxy: first.options.proxy.clone(),
                    socket_opts: first.options.socket_opts.clone(),
                };
                let connected = self
                    .connector
                    .connect(&dial_target, &connect_opts, None)
                    .await?;
                if connected.protocol != Protocol::Http2 {
                    return Err(EngineError::UnsupportedProtocol(
                        "Http2SinglePacket requires an HTTP/2 connection".into(),
                    ));
                }

                let meta = ConnectionMetadata {
                    connection_id: ConnectionId::new(),
                    reused: false,
                    protocol: Protocol::Http2,
                    local_addr: connected.local_addr,
                    remote_addr: connected.remote_addr,
                    tls: connected.tls,
                    stream_id: None,
                };
                let conn_timings = H2ConnTimings {
                    queue_wait: Duration::ZERO,
                    dns: connected.dns_duration,
                    tcp_connect: Some(connected.tcp_connect_duration),
                    tls_handshake: connected.tls_handshake_duration,
                };

                let mut h2 = H2Connection::handshake(connected.stream, h2_profile).await?;
                let streams = h2
                    .stage_single_packet(&prepared_items, split_bytes, warm_ping)
                    .await?;
                let staged_count = streams.len();

                self.staged_h2 = Some(StagedH2Batch {
                    conn: h2,
                    meta,
                    conn_timings,
                    plans,
                    streams,
                });

                Ok(BatchPrepareReport {
                    batch_id: self.batch_id,
                    staged_count,
                    prepare_duration: start.elapsed(),
                })
            }
            SyncStrategy::Http3Burst => {
                let items: Vec<QueuedItem> = std::mem::take(&mut self.queued);
                if items.is_empty() {
                    return Ok(BatchPrepareReport {
                        batch_id: self.batch_id,
                        staged_count: 0,
                        prepare_duration: start.elapsed(),
                    });
                }

                let mut prepared_items = Vec::with_capacity(items.len());
                let mut plans = Vec::with_capacity(items.len());
                for item in items {
                    let mut materialized = if item.plan.derived_fields.is_empty() {
                        item.plan.request.clone()
                    } else {
                        apply_derived_fields(
                            item.plan.request.clone(),
                            &item.plan.derived_fields,
                            &MaterializeContext::default(),
                        )?
                    };
                    // Derived fields can change the address too.
                    self.guardrail
                        .check_url_and_safety(&item.plan.target.url_of(&materialized), item.plan.options.safety_class)?;
                    if let Some(fp) = &item.plan.options.client_fingerprint {
                        materialized.apply_header_order(&fp.default_header_order);
                    }
                    prepared_items.push((
                        materialized,
                        item.plan.target.clone(),
                        item.plan.options.clone(),
                    ));
                    plans.push(item.plan);
                }
                let first = &plans[0];
                if first.target.scheme != Scheme::Https {
                    return Err(engine_h3::unsupported_error());
                }
                // They go out together or not at all.
                self.guardrail.spend(plans.len() as u64)?;
                let tls_profile = first
                    .options
                    .tls_profile
                    .clone()
                    .or_else(|| first.options.client_fingerprint.as_ref().map(|f| f.tls.clone()));
                let h3_profile = first
                    .options
                    .client_fingerprint
                    .as_ref()
                    .map(|f| f.http3.clone());
                let connect_opts = ConnectOptions {
                    timeouts: first.options.timeouts.clone(),
                    tls_profile,
                    http2_profile: None,
                    http3_profile: h3_profile,
                    proxy: first.options.proxy.clone(),
                    socket_opts: first.options.socket_opts.clone(),
                };

                let (h3, h3_meta) = QuinnH3Connection::connect(&first.target, &connect_opts).await?;
                let meta = ConnectionMetadata {
                    connection_id: ConnectionId::new(),
                    reused: false,
                    protocol: Protocol::Http3,
                    local_addr: h3_meta.local_addr,
                    remote_addr: h3_meta.remote_addr,
                    tls: Some(h3_meta.tls),
                    stream_id: None,
                };
                let conn_timings = H3ConnTimings {
                    queue_wait: Duration::ZERO,
                    dns: h3_meta.dns_duration,
                    quic_handshake: Some(h3_meta.quic_handshake_duration),
                };

                let streams = h3.stage_burst(&prepared_items).await?;
                let staged_count = streams.len();
                self.staged_h3 = Some(StagedH3Batch {
                    conn: h3,
                    meta,
                    conn_timings,
                    plans,
                    streams,
                });

                Ok(BatchPrepareReport {
                    batch_id: self.batch_id,
                    staged_count,
                    prepare_duration: start.elapsed(),
                })
            }
            SyncStrategy::Concurrent { .. } | SyncStrategy::Paced { .. } => {
                return Ok(BatchPrepareReport {
                    batch_id: self.batch_id,
                    staged_count: self.queued.len(),
                    prepare_duration: start.elapsed(),
                });
            }
            SyncStrategy::Http1LastByteSync {
                tail_bytes,
                inter_stage_delay,
                ..
            } => {
                let tail_bytes = *tail_bytes;
                let inter_stage_delay = *inter_stage_delay;
                let mut prepared_items = Vec::with_capacity(self.queued.len());
                for item in self.queued.drain(..) {
                    if item.plan.target.protocol == ProtocolPreference::Http3Only {
                        return Err(EngineError::UnsupportedProtocol("Http1LastByteSync can't use http/3".into()));
                    }
                    let mut materialized = if item.plan.derived_fields.is_empty() {
                        item.plan.request.clone()
                    } else {
                        apply_derived_fields(
                            item.plan.request.clone(),
                            &item.plan.derived_fields,
                            &MaterializeContext::default(),
                        )?
                    };
                    // Derived fields can change the address too.
                    self.guardrail
                        .check_url_and_safety(&item.plan.target.url_of(&materialized), item.plan.options.safety_class)?;
                    if let Some(fp) = &item.plan.options.client_fingerprint {
                        materialized.apply_header_order(&fp.default_header_order);
                    }
                    prepared_items.push((item, materialized));
                }
                // They go out together or not at all.
                self.guardrail.spend(prepared_items.len() as u64)?;

                let mut handles = Vec::with_capacity(prepared_items.len());
                for (item, materialized) in prepared_items {
                    let connector = self.connector.clone();
                    handles.push(tokio::spawn(async move {
                        let full_wire = serialize_request(&materialized, &item.plan.target)?;
                        let (prefix, tail) = split_tail(&full_wire, tail_bytes);

                        let connect_opts = ConnectOptions {
                            timeouts: item.plan.options.timeouts.clone(),
                            tls_profile: item.plan.options.tls_profile.clone().or_else(|| {
                                item.plan
                                    .options
                                    .client_fingerprint
                                    .as_ref()
                                    .map(|f| f.tls.clone())
                            }),
                            http2_profile: None,
                            http3_profile: None,
                            proxy: item.plan.options.proxy.clone(),
                            socket_opts: item.plan.options.socket_opts.clone(),
                        };

                        let connected = connector
                            .connect(&item.plan.target, &connect_opts, None)
                            .await?;

                        let meta = ConnectionMetadata {
                            connection_id: ConnectionId::new(),
                            reused: false,
                            protocol: connected.protocol,
                            local_addr: connected.local_addr,
                            remote_addr: connected.remote_addr,
                            tls: connected.tls,
                            stream_id: None,
                        };
                        let conn_timings = ConnTimings {
                            queue_wait: Duration::ZERO,
                            dns: connected.dns_duration,
                            tcp_connect: Some(connected.tcp_connect_duration),
                            tls_handshake: connected.tls_handshake_duration,
                        };

                        let mut h1 = H1Connection::new(connected.stream);
                        // Ensure prefix flushes promptly to the remote server's read buffer.
                        let _ = h1.set_nodelay(true);
                        h1.stage_prefix(&prefix).await?;

                        Ok::<StagedH1Item, EngineError>(StagedH1Item {
                            index: item.index,
                            plan: item.plan,
                            materialized_req: materialized,
                            full_wire,
                            tail,
                            conn: h1,
                            meta,
                            conn_timings,
                        })
                    }));
                }

                let mut staged = Vec::with_capacity(handles.len());
                for h in handles {
                    let item = h
                        .await
                        .map_err(|e| EngineError::Batch(format!("prepare task panicked: {e}")))??;
                    staged.push(item);
                }
                staged.sort_by_key(|s| s.index);

                if !inter_stage_delay.is_zero() {
                    tokio::time::sleep(inter_stage_delay).await;
                }

                let staged_count = staged.len();
                self.staged_h1 = Some(staged);
                Ok(BatchPrepareReport {
                    batch_id: self.batch_id,
                    staged_count,
                    prepare_duration: start.elapsed(),
                })
            }
        }
    }

    async fn release(mut self: Box<Self>) -> Result<BatchResult, EngineError> {
        match self.strategy.clone() {
            SyncStrategy::Http2SinglePacket { use_tcp_cork, .. } => {
                if self.staged_h2.is_none() {
                    self.prepare().await?;
                }
                let batch_id = self.batch_id;
                let Some(mut staged) = self.staged_h2.take() else {
                    return Ok(BatchResult {
                        batch_id,
                        strategy: self.strategy,
                        exchanges: Vec::new(),
                        send_spread: Duration::ZERO,
                        ttfb_spread: None,
                    });
                };

                let started = Instant::now();
                let outputs = staged
                    .conn
                    .release_single_packet(staged.streams, use_tcp_cork, staged.conn_timings)
                    .await?;

                let mut exchanges = Vec::with_capacity(outputs.len());
                for (idx, (out_res, plan)) in outputs.into_iter().zip(staged.plans).enumerate() {
                    let rec = match out_res {
                        Ok(out) => {
                            let mut meta = staged.meta.clone();
                            meta.reused = idx > 0;
                            meta.stream_id = Some(out.stream_id as u64);
                            ExchangeRecord {
                                exchange_id: ExchangeId::new(),
                                job_id: None,
                                batch_id: Some(batch_id),
                                session_slot: plan.options.session_slot.clone(),
                                sequence: idx as u64,
                                attribution: plan.attribution,
                                applied_payloads: Vec::new(),
                                target: plan.target,
                                request: out.sent_request,
                                response: Some(out.response),
                                error: None,
                                resent: false,
                                connection: meta,
                                metrics: out.metrics,
                                trigger_hits: Vec::new(),
                            }
                        }
                        Err(err) => {
                            failed_exchange(Some(batch_id), idx as u64, &plan, &err, started.elapsed())
                        }
                    };
                    exchanges.push(rec);
                }

                let (send_spread, ttfb_spread) = Self::compute_spreads(&exchanges);
                Ok(BatchResult {
                    batch_id,
                    strategy: self.strategy,
                    exchanges,
                    send_spread,
                    ttfb_spread,
                })
            }
            SyncStrategy::Http3Burst => {
                if self.staged_h3.is_none() {
                    self.prepare().await?;
                }
                let batch_id = self.batch_id;
                let Some(staged) = self.staged_h3.take() else {
                    return Ok(BatchResult {
                        batch_id,
                        strategy: self.strategy,
                        exchanges: Vec::new(),
                        send_spread: Duration::ZERO,
                        ttfb_spread: None,
                    });
                };

                let started = Instant::now();
                let outputs = staged
                    .conn
                    .release_burst(staged.streams, staged.conn_timings)
                    .await;

                let mut exchanges = Vec::with_capacity(outputs.len());
                for (idx, (out_res, plan)) in outputs.into_iter().zip(staged.plans).enumerate() {
                    let rec = match out_res {
                        Ok(out) => {
                            let mut meta = staged.meta.clone();
                            meta.reused = idx > 0;
                            meta.stream_id = Some(out.stream_id);
                            ExchangeRecord {
                                exchange_id: ExchangeId::new(),
                                job_id: None,
                                batch_id: Some(batch_id),
                                session_slot: plan.options.session_slot.clone(),
                                sequence: idx as u64,
                                attribution: plan.attribution,
                                applied_payloads: Vec::new(),
                                target: plan.target,
                                request: out.sent_request,
                                response: Some(out.response),
                                error: None,
                                resent: false,
                                connection: meta,
                                metrics: out.metrics,
                                trigger_hits: Vec::new(),
                            }
                        }
                        Err(err) => {
                            failed_exchange(Some(batch_id), idx as u64, &plan, &err, started.elapsed())
                        }
                    };
                    exchanges.push(rec);
                }

                let (send_spread, ttfb_spread) = Self::compute_spreads(&exchanges);
                Ok(BatchResult {
                    batch_id,
                    strategy: self.strategy,
                    exchanges,
                    send_spread,
                    ttfb_spread,
                })
            }
            SyncStrategy::Concurrent { max_in_flight } => {
                let sem = Arc::new(Semaphore::new(max_in_flight.max(1)));
                let batch_id = self.batch_id;
                let mut handles = Vec::with_capacity(self.queued.len());

                for item in self.queued.drain(..) {
                    let engine = self.engine.clone();
                    let sem = sem.clone();
                    handles.push(tokio::spawn(async move {
                        let _permit = sem.acquire_owned().await.unwrap();
                        let idx = item.index;
                        let started = Instant::now();
                        let mut rec = match engine.send(item.plan.clone()).await {
                            Ok(r) => r,
                            Err(err) => {
                                failed_exchange(Some(batch_id), idx as u64, &item.plan, &err, started.elapsed())
                            }
                        };
                        rec.batch_id = Some(batch_id);
                        rec.sequence = idx as u64;
                        (idx, rec)
                    }));
                }

                let mut pairs = Vec::with_capacity(handles.len());
                for h in handles {
                    pairs.push(
                        h.await
                            .map_err(|e| EngineError::Batch(format!("batch task panicked: {e}")))?,
                    );
                }
                pairs.sort_by_key(|(idx, _)| *idx);
                let exchanges: Vec<ExchangeRecord> = pairs.into_iter().map(|(_, r)| r).collect();
                let (send_spread, ttfb_spread) = Self::compute_spreads(&exchanges);
                Ok(BatchResult {
                    batch_id,
                    strategy: self.strategy,
                    exchanges,
                    send_spread,
                    ttfb_spread,
                })
            }
            SyncStrategy::Paced { interval, .. } => {
                let batch_id = self.batch_id;
                let mut exchanges = Vec::with_capacity(self.queued.len());
                for (i, item) in self.queued.drain(..).enumerate() {
                    if i > 0 && !interval.is_zero() {
                        tokio::time::sleep(interval).await;
                    }
                    let started = Instant::now();
                    let mut rec = match self.engine.send(item.plan.clone()).await {
                        Ok(r) => r,
                        Err(err) => {
                            let took = started.elapsed();
                            failed_exchange(Some(batch_id), item.index as u64, &item.plan, &err, took)
                        }
                    };
                    rec.batch_id = Some(batch_id);
                    rec.sequence = item.index as u64;
                    exchanges.push(rec);
                }
                let (send_spread, ttfb_spread) = Self::compute_spreads(&exchanges);
                Ok(BatchResult {
                    batch_id,
                    strategy: self.strategy,
                    exchanges,
                    send_spread,
                    ttfb_spread,
                })
            }
            SyncStrategy::Http1LastByteSync {
                disable_nagle_on_flush,
                ..
            } => {
                if self.staged_h1.is_none() {
                    self.prepare().await?;
                }
                let staged = self.staged_h1.take().unwrap_or_default();
                let batch_id = self.batch_id;
                let count = staged.len();
                if count == 0 {
                    return Ok(BatchResult {
                        batch_id,
                        strategy: self.strategy,
                        exchanges: Vec::new(),
                        send_spread: Duration::ZERO,
                        ttfb_spread: None,
                    });
                }

                let barrier = Arc::new(Barrier::new(count));
                let mut handles = Vec::with_capacity(count);

                for mut item in staged {
                    let barrier = barrier.clone();
                    handles.push(tokio::spawn(async move {
                        let _ = item.conn.set_nodelay(disable_nagle_on_flush);
                        // Synchronize all N tasks right before flushing the final byte(s).
                        barrier.wait().await;

                        let idx = item.index;
                        let started = Instant::now();
                        let rec = match item
                            .conn
                            .release_tail_and_read(
                                &item.tail,
                                &item.full_wire,
                                &item.materialized_req,
                                &item.plan.options,
                                false,
                                item.conn_timings,
                            )
                            .await
                        {
                            Ok(out) => ExchangeRecord {
                                exchange_id: ExchangeId::new(),
                                job_id: None,
                                batch_id: Some(batch_id),
                                session_slot: item.plan.options.session_slot.clone(),
                                sequence: idx as u64,
                                attribution: item.plan.attribution.clone(),
                                applied_payloads: Vec::new(),
                                target: item.plan.target.clone(),
                                request: out.sent_request,
                                response: Some(out.response),
                                error: None,
                                resent: false,
                                connection: item.meta,
                                metrics: out.metrics,
                                trigger_hits: Vec::new(),
                            },
                            Err(err) => {
                                failed_exchange(Some(batch_id), idx as u64, &item.plan, &err, started.elapsed())
                            }
                        };
                        (idx, rec)
                    }));
                }

                let mut pairs = Vec::with_capacity(count);
                for h in handles {
                    pairs.push(
                        h.await
                            .map_err(|e| EngineError::Batch(format!("release task panicked: {e}")))?,
                    );
                }
                pairs.sort_by_key(|(idx, _)| *idx);
                let exchanges: Vec<ExchangeRecord> = pairs.into_iter().map(|(_, r)| r).collect();
                let (send_spread, ttfb_spread) = Self::compute_spreads(&exchanges);
                Ok(BatchResult {
                    batch_id,
                    strategy: self.strategy,
                    exchanges,
                    send_spread,
                    ttfb_spread,
                })
            }
        }
    }
}

/// The record of a request that got no response, `took` after the engine began to send it.
pub(crate) fn failed_exchange(
    batch_id: Option<BatchId>,
    sequence: u64,
    plan: &RequestPlan,
    err: &EngineError,
    took: Duration,
) -> ExchangeRecord {
    let mut metrics = ExchangeMetrics::default();
    metrics.timings.started_at_utc -= took;
    metrics.timings.total = took;
    let raw = plan
        .request
        .to_h1_bytes(&plan.target)
        .unwrap_or_default();
    ExchangeRecord {
        exchange_id: ExchangeId::new(),
        job_id: None,
        batch_id,
        session_slot: plan.options.session_slot.clone(),
        sequence,
        attribution: plan.attribution.clone(),
        applied_payloads: Vec::new(),
        target: plan.target.clone(),
        request: SentRequest::from_wire(plan.request.clone(), &raw, plan.options.capture_raw_wire),
        response: None,
        error: Some(ExchangeError::from(err)),
        resent: matches!(err, EngineError::Resent(_)),
        connection: ConnectionMetadata {
            connection_id: ConnectionId::new(),
            reused: false,
            protocol: Protocol::Http1_1,
            local_addr: None,
            remote_addr: None,
            tls: None,
            stream_id: None,
        },
        metrics,
        trigger_hits: Vec::new(),
    }
}
