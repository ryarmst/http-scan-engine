use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use engine_core::{
    apply_derived_fields, ConnectOptions, ConnectionId, ConnectionMetadata, EngineError,
    ExchangeId, ExchangeRecord, ExecutionPolicy, FixupPolicy, MaterializeContext, Protocol, ProtocolPreference, RateBudget,
    RedirectPolicy, RequestPlan, SafetyClass, ScanJobSpec, Scheme, ScopeGuardrail, SocketOptions,
    SyncStrategy, Target, TimeoutConfig, WireRequest,
};
use engine_h1::{ConnTimings, H1Connection};
use engine_h2::{H2ConnTimings, H2Connection};
use engine_h3::{H3ConnTimings, QuinnH3Connection};
use engine_transport::{RustlsConnector, TlsConnector, TransportConnector};
use engine_ws::{WsConnectOptions, WsSession};
use url::Url;

use crate::batch::{DefaultRequestBatch, RequestBatch};
use crate::expand::DEFAULT_MAX_JOB_REQUESTS;
use crate::hooks::{EngineHook, RequestContext, WireDirection};
use crate::job_runner::{
    expand_job, spawn_scan_job, spawn_scan_program, ExpandedJob, JobHandle, ProgramJobConfig, ScanProgram,
};
use crate::pinned::{
    H1PinnedConnection, H2PinnedConnection, H3PinnedConnection, PinnedConnection,
};
use crate::pool::{ConnectionPool, PoolKey, PooledStream};
use crate::rate::{PayloadStore, RateBudgetManager};
use crate::sinks::ExchangeSink;

/// Primary execution interface for the HTTP engine.
#[async_trait]
pub trait HttpEngine: Send + Sync {
    async fn send(&self, plan: RequestPlan) -> Result<ExchangeRecord, EngineError>;

    async fn get(&self, url: &str) -> Result<ExchangeRecord, EngineError> {
        let plan = RequestPlan::from_url(url)?;
        self.send(plan).await
    }

    /// Opens a connection to send several requests on. The scope isn't checked here, because its patterns may name
    /// paths, and there is no request yet. Every request on the connection is checked. If the application must not even
    /// see a connection, check the first request before you call this, as flows do.
    async fn connect(
        &self,
        target: &Target,
        opts: ConnectOptions,
    ) -> Result<Box<dyn PinnedConnection>, EngineError>;

    /// Establish an RFC 6455 WebSocket session via HTTP/1.1 `101 Switching Protocols` handoff,
    /// reusing all target resolution, SNI, proxy, TLS profile, and scope guardrail settings.
    async fn connect_ws(
        &self,
        target: &Target,
        path: &str,
        ws_opts: WsConnectOptions,
        conn_opts: ConnectOptions,
    ) -> Result<Box<dyn WsSession>, EngineError>;

    fn batch(&self, strategy: SyncStrategy) -> Box<dyn RequestBatch>;

    async fn start_job(
        &self,
        spec: ScanJobSpec,
        sink: Arc<dyn ExchangeSink>,
    ) -> Result<JobHandle, EngineError>;

    async fn start_program(
        &self,
        config: ProgramJobConfig,
        program: Arc<dyn ScanProgram>,
        sink: Arc<dyn ExchangeSink>,
    ) -> Result<JobHandle, EngineError>;
}

pub struct HttpEngineBuilder {
    tls: Arc<dyn TlsConnector>,
    guardrail: ScopeGuardrail,
    max_idle_per_host: usize,
    max_streams_per_h2_conn: usize,
    max_streams_per_h3_conn: usize,
    idle_ttl: Duration,
    max_job_requests: u64,
    hooks: Vec<Arc<dyn EngineHook>>,
}

impl Default for HttpEngineBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl HttpEngineBuilder {
    pub fn new() -> Self {
        Self {
            tls: Arc::new(RustlsConnector::new()),
            guardrail: ScopeGuardrail::default(),
            max_idle_per_host: 64,
            max_streams_per_h2_conn: 100,
            max_streams_per_h3_conn: 100,
            idle_ttl: Duration::from_secs(60),
            max_job_requests: DEFAULT_MAX_JOB_REQUESTS,
            hooks: Vec::new(),
        }
    }

    pub fn with_tls_connector(mut self, tls: Arc<dyn TlsConnector>) -> Self {
        self.tls = tls;
        self
    }

    #[cfg(feature = "tls-boring")]
    pub fn with_boring_tls(mut self) -> Self {
        self.tls = Arc::new(engine_transport::BoringTlsConnector::new());
        self
    }

    pub fn with_scope_guardrail(mut self, guardrail: ScopeGuardrail) -> Self {
        self.guardrail = guardrail;
        self
    }

    pub fn with_max_idle_per_host(mut self, max: usize) -> Self {
        self.max_idle_per_host = max;
        self
    }

    pub fn with_max_streams_per_h2_conn(mut self, max: usize) -> Self {
        self.max_streams_per_h2_conn = max.max(1);
        self
    }

    pub fn with_max_streams_per_h3_conn(mut self, max: usize) -> Self {
        self.max_streams_per_h3_conn = max.max(1);
        self
    }

    pub fn with_idle_ttl(mut self, ttl: Duration) -> Self {
        self.idle_ttl = ttl;
        self
    }

    /// Refuses jobs with more requests than this, such as a cluster bomb over several long lists.
    pub fn with_max_job_requests(mut self, max: u64) -> Self {
        self.max_job_requests = max;
        self
    }

    pub fn with_hook(mut self, hook: Arc<dyn EngineHook>) -> Self {
        self.hooks.push(hook);
        self
    }

    pub fn build(self) -> Result<DefaultHttpEngine, EngineError> {
        Ok(DefaultHttpEngine {
            inner: Arc::new(EngineInner {
                connector: TransportConnector::new(self.tls),
                pool: ConnectionPool::new(
                    self.max_idle_per_host,
                    self.idle_ttl,
                    self.max_streams_per_h2_conn,
                    self.max_streams_per_h3_conn,
                ),
                rate_budgets: RateBudgetManager::new(),
                payload_store: PayloadStore::new(),
                max_job_requests: self.max_job_requests,
                hooks: self.hooks,
                seq: AtomicU64::new(0),
            }),
            guardrail: self.guardrail,
            defaults: Arc::default(),
        })
    }
}

struct EngineInner {
    connector: TransportConnector,
    pool: ConnectionPool,
    rate_budgets: RateBudgetManager,
    payload_store: PayloadStore,
    max_job_requests: u64,
    hooks: Vec<Arc<dyn EngineHook>>,
    seq: AtomicU64,
}

#[derive(Clone)]
pub struct DefaultHttpEngine {
    inner: Arc<EngineInner>,
    /// Holds for everything that is sent through this handle.
    guardrail: ScopeGuardrail,
    /// Settings for requests that have none of their own.
    defaults: Arc<ExecutionPolicy>,
}

impl DefaultHttpEngine {
    /// The same engine with another limit. The limits that it has already stay.
    pub fn within(&self, limit: ScopeGuardrail) -> Self {
        Self {
            inner: self.inner.clone(),
            guardrail: limit.within(self.guardrail.clone()),
            defaults: self.defaults.clone(),
        }
    }

    /// The same engine, with settings for requests that have none of their own.
    pub fn with_defaults(mut self, defaults: &ExecutionPolicy) -> Self {
        self.defaults = Arc::new(defaults.clone());
        self
    }

    pub(crate) fn fill_defaults(&self, plan: &mut RequestPlan) {
        let (d, o) = (&self.defaults, &mut plan.options);
        if o.protocol.is_none() && plan.target.protocol == ProtocolPreference::default() {
            o.protocol = d.protocol;
        }
        // A fingerprint has a TLS profile of its own, so the two belong together.
        if o.tls_profile.is_none() && o.client_fingerprint.is_none() {
            o.tls_profile.clone_from(&d.tls_profile);
            o.client_fingerprint.clone_from(&d.client_fingerprint);
        }
        if o.proxy.is_none() {
            o.proxy.clone_from(&d.proxy);
        }
        if let Some(timeouts) = d.timeouts.as_ref().filter(|_| o.timeouts == TimeoutConfig::default()) {
            o.timeouts = timeouts.clone();
        }
        if let Some(socket) = d.socket_opts.as_ref().filter(|_| o.socket_opts == SocketOptions::default()) {
            o.socket_opts = socket.clone();
        }
    }

    /// Builds the requests of a job without sending them. They are all in memory at once, so a job may have at most
    /// [`MAX_EXPANDED_REQUESTS`](crate::expand::MAX_EXPANDED_REQUESTS) here.
    pub async fn expand_job(&self, spec: &ScanJobSpec) -> Result<ExpandedJob, EngineError> {
        expand_job(spec, &self.inner.payload_store, self.inner.max_job_requests.min(crate::expand::MAX_EXPANDED_REQUESTS)).await
    }

    pub(crate) fn request_limit_reached(&self) -> Option<u64> {
        self.guardrail.request_limit_reached()
    }

    pub(crate) fn max_job_requests(&self) -> u64 {
        self.inner.max_job_requests
    }

    /// Configure engine-wide keyed rate budgets shared across all concurrent jobs.
    pub async fn set_rate_budgets(&self, budgets: Vec<RateBudget>) {
        self.inner.rate_budgets.set_budgets(budgets).await;
    }

    pub fn rate_budgets(&self) -> RateBudgetManager {
        self.inner.rate_budgets.clone()
    }

    /// Access the content-addressed payload store for `PayloadSource::ContentAddressed`.
    pub fn payload_store(&self) -> PayloadStore {
        self.inner.payload_store.clone()
    }
    /// Sends one request. Sets `resent` if it was sent again after a reused connection closed.
    async fn execute_single_hop(
        &self,
        plan: &RequestPlan,
        resent: &mut bool,
    ) -> Result<ExchangeRecord, EngineError> {
        let effective_proto = plan.options.protocol.unwrap_or(plan.target.protocol);

        // Materialize post-insertion derived fields if present.
        let mut materialized_req = if plan.derived_fields.is_empty() {
            plan.request.clone()
        } else {
            apply_derived_fields(
                plan.request.clone(),
                &plan.derived_fields,
                &MaterializeContext::default(),
            )?
        };
        if let Some(fp) = &plan.options.client_fingerprint {
            materialized_req.apply_header_order(&fp.default_header_order);
        }
        self.guardrail
            .check_url_and_safety(&plan.target.url_of(&materialized_req), plan.options.safety_class)?;
        if effective_proto == ProtocolPreference::Http3Only && plan.target.scheme != Scheme::Https {
            return Err(engine_h3::unsupported_error());
        }
        self.guardrail.spend(1)?;

        let mut dial_target = plan.target.clone();
        dial_target.protocol = effective_proto;

        let effective_tls = plan
            .options
            .tls_profile
            .clone()
            .or_else(|| plan.options.client_fingerprint.as_ref().map(|f| f.tls.clone()));
        let effective_h2 = plan
            .options
            .client_fingerprint
            .as_ref()
            .map(|f| f.http2.clone());
        let effective_h3 = plan
            .options
            .client_fingerprint
            .as_ref()
            .map(|f| f.http3.clone());

        let pool_key = PoolKey::from_target(
            &dial_target,
            effective_proto,
            plan.options.proxy.as_ref(),
            effective_tls.as_ref(),
            effective_h2.as_ref(),
            effective_h3.as_ref(),
        );

        // 1. Fast path: try reusing an already-open shared H3/H2 multiplexed connection or idle H1 socket.
        if effective_proto == ProtocolPreference::Http3Only {
            if let Some((h3, mut meta, _guard)) = self.inner.pool.acquire_h3(&pool_key).await {
                match h3
                    .send_request(
                        &materialized_req,
                        &dial_target,
                        &plan.options,
                        true,
                        H3ConnTimings::default(),
                    )
                    .await
                {
                    Ok(out) => {
                        meta.stream_id = Some(out.stream_id);
                        return Ok(self
                            .build_record(plan, out.sent_request, out.response, out.metrics, meta)
                            .await);
                    }
                    Err(e) => *resent |= self.resend_after(plan, e)?,
                }
            }
        } else if effective_proto != ProtocolPreference::Http1Only {
            if let Some((h2, mut meta)) = self.inner.pool.acquire_h2(&pool_key).await {
                match h2
                    .send_request(
                        materialized_req.clone(),
                        dial_target.clone(),
                        plan.options.clone(),
                        true,
                        H2ConnTimings::default(),
                    )
                    .await
                {
                    Ok(out) => {
                        meta.stream_id = Some(out.stream_id as u64);
                        return Ok(self
                            .build_record(plan, out.sent_request, out.response, out.metrics, meta)
                            .await);
                    }
                    Err(e) => *resent |= self.resend_after(plan, e)?,
                }
            }
        }

        if effective_proto != ProtocolPreference::Http3Only && !*resent {
            if let Some(pooled) = self.inner.pool.checkout_h1(&pool_key).await {
                let PooledStream::H1(mut h1) = pooled.stream;
                match h1
                    .send_request(
                        &materialized_req,
                        &dial_target,
                        &plan.options,
                        true,
                        ConnTimings::default(),
                    )
                    .await
                {
                    Ok(out) => {
                        let meta = pooled.meta.clone();
                        if out.keep_alive {
                            self.inner.pool.checkin_h1(pool_key, h1, pooled.meta).await;
                        }
                        return Ok(self
                            .build_record(plan, out.sent_request, out.response, out.metrics, meta)
                            .await);
                    }
                    Err(e) if h1.stream().io_metrics().bytes_read > 0 => return Err(e),
                    Err(e) => *resent |= self.resend_after(plan, e)?,
                }
            }
        }

        // 2. Dial fresh connection (with single-flight coalescing for H2/H3 so cold bursts share 1 socket).
        let connect_opts = ConnectOptions {
            timeouts: plan.options.timeouts.clone(),
            tls_profile: effective_tls,
            http2_profile: effective_h2.clone(),
            http3_profile: effective_h3,
            proxy: plan.options.proxy.clone(),
            socket_opts: plan.options.socket_opts.clone(),
        };

        if effective_proto == ProtocolPreference::Http3Only {
            let dial_lock = self.inner.pool.dial_lock(&pool_key).await;
            let guard = dial_lock.lock().await;
            if let Some((h3, mut meta, _sg)) = self.inner.pool.acquire_h3(&pool_key).await {
                drop(guard);
                let out = h3
                    .send_request(
                        &materialized_req,
                        &dial_target,
                        &plan.options,
                        true,
                        H3ConnTimings::default(),
                    )
                    .await?;
                meta.stream_id = Some(out.stream_id);
                return Ok(self
                    .build_record(plan, out.sent_request, out.response, out.metrics, meta)
                    .await);
            }

            let (h3, h3_meta) = QuinnH3Connection::connect(&dial_target, &connect_opts).await?;
            let meta = ConnectionMetadata {
                connection_id: ConnectionPool::new_connection_id(),
                reused: false,
                protocol: Protocol::Http3,
                local_addr: h3_meta.local_addr,
                remote_addr: h3_meta.remote_addr,
                tls: Some(h3_meta.tls),
                stream_id: None,
            };
            let _sg = self
                .inner
                .pool
                .register_h3(pool_key, h3.clone(), meta.clone())
                .await;
            drop(guard);

            let conn_timings = H3ConnTimings {
                queue_wait: Duration::ZERO,
                dns: h3_meta.dns_duration,
                quic_handshake: Some(h3_meta.quic_handshake_duration),
            };
            let out = h3
                .send_request(
                    &materialized_req,
                    &dial_target,
                    &plan.options,
                    false,
                    conn_timings,
                )
                .await?;
            let mut rec_meta = meta;
            rec_meta.stream_id = Some(out.stream_id);
            return Ok(self
                .build_record(
                    plan,
                    out.sent_request,
                    out.response,
                    out.metrics,
                    rec_meta,
                )
                .await);
        }

        let coalesce_h2 = matches!(
            effective_proto,
            ProtocolPreference::Http2Only | ProtocolPreference::Http2PriorKnowledge
        ) || (effective_proto == ProtocolPreference::Auto
            && dial_target.scheme == Scheme::Https
            && !self.inner.pool.chose_h1(&pool_key));

        let maybe_dial_guard = if coalesce_h2 {
            let dl = self.inner.pool.dial_lock(&pool_key).await;
            let g = dl.lock_owned().await;
            if let Some((h2, mut meta)) = self.inner.pool.acquire_h2(&pool_key).await {
                drop(g);
                let out = h2
                    .send_request(
                        materialized_req,
                        dial_target,
                        plan.options.clone(),
                        true,
                        H2ConnTimings::default(),
                    )
                    .await?;
                meta.stream_id = Some(out.stream_id as u64);
                return Ok(self
                    .build_record(plan, out.sent_request, out.response, out.metrics, meta)
                    .await);
            }
            // The dial that this one waited for found that the server speaks HTTP/1.1. Dialing one by one would
            // only make every request wait for the handshakes of all those before it.
            (!self.inner.pool.chose_h1(&pool_key)).then_some(g)
        } else {
            None
        };

        let connected = self
            .inner
            .connector
            .connect(&dial_target, &connect_opts, None)
            .await?;

        let meta = ConnectionMetadata {
            connection_id: ConnectionPool::new_connection_id(),
            reused: false,
            protocol: connected.protocol,
            local_addr: connected.local_addr,
            remote_addr: connected.remote_addr,
            tls: connected.tls,
            stream_id: None,
        };

        if effective_proto == ProtocolPreference::Auto && dial_target.scheme == Scheme::Https {
            self.inner.pool.note_choice(&pool_key, connected.protocol != Protocol::Http2);
        }

        match connected.protocol {
            Protocol::Http2 => {
                let h2_profile = effective_h2.unwrap_or_default();
                let h2 = H2Connection::handshake(connected.stream, h2_profile).await?;
                let mux = h2.into_multiplexed();
                self.inner
                    .pool
                    .register_h2(pool_key, mux.clone(), meta.clone())
                    .await;
                drop(maybe_dial_guard);

                let conn_timings = H2ConnTimings {
                    queue_wait: Duration::ZERO,
                    dns: connected.dns_duration,
                    tcp_connect: Some(connected.tcp_connect_duration),
                    tls_handshake: connected.tls_handshake_duration,
                };
                let out = mux
                    .send_request(
                        materialized_req,
                        dial_target,
                        plan.options.clone(),
                        false,
                        conn_timings,
                    )
                    .await?;
                let mut rec_meta = meta;
                rec_meta.stream_id = Some(out.stream_id as u64);
                Ok(self
                    .build_record(
                        plan,
                        out.sent_request,
                        out.response,
                        out.metrics,
                        rec_meta,
                    )
                    .await)
            }
            _ => {
                drop(maybe_dial_guard);
                let conn_timings = ConnTimings {
                    queue_wait: Duration::ZERO,
                    dns: connected.dns_duration,
                    tcp_connect: Some(connected.tcp_connect_duration),
                    tls_handshake: connected.tls_handshake_duration,
                };
                let mut h1 = H1Connection::new(connected.stream);
                let out = h1
                    .send_request(
                        &materialized_req,
                        &dial_target,
                        &plan.options,
                        false,
                        conn_timings,
                    )
                    .await?;
                if out.keep_alive {
                    self.inner.pool.checkin_h1(pool_key, h1, meta.clone()).await;
                }
                Ok(self
                    .build_record(plan, out.sent_request, out.response, out.metrics, meta)
                    .await)
            }
        }
    }

    /// See [`resend_after`]. Counts the second request, unless the first one was never sent.
    fn resend_after(&self, plan: &RequestPlan, err: EngineError) -> Result<bool, EngineError> {
        let sent = !matches!(err, EngineError::NotSent(_));
        let again = resend_after(plan, err)?;
        if sent {
            self.guardrail.spend(1)?;
        }
        Ok(again)
    }

    async fn build_record(
        &self,
        plan: &RequestPlan,
        sent_request: engine_core::SentRequest,
        response: engine_core::WireResponse,
        metrics: engine_core::ExchangeMetrics,
        meta: ConnectionMetadata,
    ) -> ExchangeRecord {
        if let Some(raw) = &sent_request.raw_wire {
            for hook in &self.inner.hooks {
                hook.on_wire_bytes(meta.connection_id, WireDirection::Send, raw)
                    .await;
            }
        }
        if let Some(raw) = &response.raw_wire {
            for hook in &self.inner.hooks {
                hook.on_wire_bytes(meta.connection_id, WireDirection::Recv, raw)
                    .await;
            }
        }

        let seq = self.inner.seq.fetch_add(1, Ordering::Relaxed);
        ExchangeRecord {
            exchange_id: ExchangeId::new(),
            job_id: None,
            batch_id: None,
            session_slot: plan.options.session_slot.clone(),
            sequence: seq,
            attribution: plan.attribution.clone(),
            applied_payloads: Vec::new(),
            target: plan.target.clone(),
            request: sent_request,
            response: Some(response),
            error: None,
            resent: false,
            connection: meta,
            metrics,
            trigger_hits: Vec::new(),
        }
    }
}

#[async_trait]
impl HttpEngine for DefaultHttpEngine {
    async fn send(&self, plan: RequestPlan) -> Result<ExchangeRecord, EngineError> {
        let mut ctx = RequestContext { plan };
        for hook in &self.inner.hooks {
            hook.before_request(&mut ctx).await?;
        }

        let mut current_plan = ctx.plan;
        self.fill_defaults(&mut current_plan);
        let max_hops = match current_plan.options.redirects {
            RedirectPolicy::FollowNone => 0,
            RedirectPolicy::Follow { max_hops, .. } => max_hops,
        };

        let mut hops = 0usize;
        let mut resent = false;
        /// Says in the last answer why its redirect wasn't followed.
        fn refused(mut record: ExchangeRecord, e: &EngineError) -> ExchangeRecord {
            record.metrics.redirect_refused = Some(e.to_string());
            record
        }
        let mut last: Option<ExchangeRecord> = None;
        loop {
            let mut hop_resent = false;
            let result = self.execute_single_hop(&current_plan, &mut hop_resent).await;
            resent |= hop_resent;
            let record = match result {
                Ok(record) => ExchangeRecord { resent, ..record },
                // The redirect is one request too many, and the answer before it stays.
                Err(e) if last.is_some() && e.is_request_limit() => return Ok(refused(last.unwrap(), &e)),
                Err(e) if resent => return Err(EngineError::Resent(Box::new(e))),
                Err(e) => return Err(e),
            };
            for hook in &self.inner.hooks {
                hook.after_exchange(&record).await;
            }

            let status = record.metrics.status_code.unwrap_or(0);
            let is_redirect = matches!(status, 301 | 302 | 303 | 307 | 308);
            if !is_redirect || hops >= max_hops {
                return Ok(record);
            }

            let Some(location) = record.metrics.redirect_location.clone() else {
                return Ok(record);
            };
            let next = redirected(&current_plan, status, &location).and_then(|next| {
                self.guardrail
                    .check_url_and_safety(&next.effective_url(), next.options.safety_class)?;
                Ok(next)
            });
            current_plan = match next {
                Ok(next) => next,
                // This response is an answer, so it is worth more than the error.
                Err(e) => return Ok(refused(record, &e)),
            };
            last = Some(record);
            hops += 1;
        }
    }

    async fn connect(
        &self,
        target: &Target,
        opts: ConnectOptions,
    ) -> Result<Box<dyn PinnedConnection>, EngineError> {
        let mut plan = RequestPlan::new(target.clone(), WireRequest::get("/"));
        plan.options.timeouts = opts.timeouts;
        plan.options.tls_profile = opts.tls_profile;
        plan.options.proxy = opts.proxy;
        plan.options.socket_opts = opts.socket_opts;
        self.fill_defaults(&mut plan);
        if let Some(protocol) = plan.options.protocol {
            plan.target.protocol = protocol;
        }
        let fingerprint = plan.options.client_fingerprint;
        let opts = ConnectOptions {
            timeouts: plan.options.timeouts,
            tls_profile: plan.options.tls_profile.or_else(|| fingerprint.as_ref().map(|f| f.tls.clone())),
            http2_profile: opts.http2_profile.or_else(|| fingerprint.as_ref().map(|f| f.http2.clone())),
            http3_profile: opts.http3_profile.or_else(|| fingerprint.map(|f| f.http3)),
            proxy: plan.options.proxy,
            socket_opts: plan.options.socket_opts,
        };
        let target = &plan.target;
        if target.protocol == ProtocolPreference::Http3Only {
            if target.scheme != Scheme::Https {
                return Err(engine_h3::unsupported_error());
            }
            let (h3, h3_meta) = QuinnH3Connection::connect(target, &opts).await?;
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
            return Ok(Box::new(H3PinnedConnection::new(
                target.clone(),
                h3,
                meta,
                conn_timings,
                self.guardrail.clone(),
            )));
        }

        let connected = self.inner.connector.connect(target, &opts, None).await?;
        let meta = ConnectionMetadata {
            connection_id: ConnectionId::new(),
            reused: false,
            protocol: connected.protocol,
            local_addr: connected.local_addr,
            remote_addr: connected.remote_addr,
            tls: connected.tls,
            stream_id: None,
        };

        match connected.protocol {
            Protocol::Http2 => {
                let h2_profile = opts.http2_profile.unwrap_or_default();
                let h2 = H2Connection::handshake(connected.stream, h2_profile).await?;
                let conn_timings = H2ConnTimings {
                    queue_wait: Duration::ZERO,
                    dns: connected.dns_duration,
                    tcp_connect: Some(connected.tcp_connect_duration),
                    tls_handshake: connected.tls_handshake_duration,
                };
                Ok(Box::new(H2PinnedConnection::new(
                    target.clone(),
                    h2,
                    meta,
                    conn_timings,
                    self.guardrail.clone(),
                )))
            }
            _ => {
                let conn_timings = ConnTimings {
                    queue_wait: Duration::ZERO,
                    dns: connected.dns_duration,
                    tcp_connect: Some(connected.tcp_connect_duration),
                    tls_handshake: connected.tls_handshake_duration,
                };
                let h1 = H1Connection::new(connected.stream);
                Ok(Box::new(H1PinnedConnection::new(
                    target.clone(),
                    h1,
                    meta,
                    conn_timings,
                    self.guardrail.clone(),
                )))
            }
        }
    }

    async fn connect_ws(
        &self,
        target: &Target,
        path: &str,
        ws_opts: WsConnectOptions,
        conn_opts: ConnectOptions,
    ) -> Result<Box<dyn WsSession>, EngineError> {
        let req_path = if path.is_empty() { "/" } else { path };
        let full_url = if req_path.starts_with('/') {
            format!("{}{}", target.origin_url(), req_path)
        } else {
            format!("{}/{}", target.origin_url(), req_path)
        };
        self.guardrail
            .check_url_and_safety(&full_url, SafetyClass::Safe)?;

        let mut h1_target = target.clone();
        h1_target.protocol = ProtocolPreference::Http1Only;

        let mut pinned = self.connect(&h1_target, conn_opts).await?;
        let (upgrade_req, sec_key) = engine_ws::build_upgrade_request(req_path, &ws_opts);
        let rec = pinned
            .send(upgrade_req, engine_core::RequestOptions::default())
            .await?;

        let status = rec.metrics.status_code.unwrap_or(0);
        if status != 101 {
            return Err(EngineError::Parse(format!(
                "WebSocket upgrade failed with HTTP status {status}"
            )));
        }

        let upgraded = pinned.into_upgraded_stream().await?;
        engine_ws::from_upgraded(upgraded, &sec_key, ws_opts)
    }

    fn batch(&self, strategy: SyncStrategy) -> Box<dyn RequestBatch> {
        Box::new(DefaultRequestBatch::new(
            strategy,
            self.clone(),
            self.inner.connector.clone(),
            self.guardrail.clone(),
        ))
    }

    async fn start_job(
        &self,
        spec: ScanJobSpec,
        sink: Arc<dyn ExchangeSink>,
    ) -> Result<JobHandle, EngineError> {
        spawn_scan_job(
            self.clone(),
            self.inner.rate_budgets.clone(),
            self.inner.payload_store.clone(),
            spec,
            sink,
        )
        .await
    }

    async fn start_program(
        &self,
        config: ProgramJobConfig,
        program: Arc<dyn ScanProgram>,
        sink: Arc<dyn ExchangeSink>,
    ) -> Result<JobHandle, EngineError> {
        spawn_scan_program(
            self.clone(),
            self.inner.rate_budgets.clone(),
            self.inner.payload_store.clone(),
            config,
            program,
            sink,
        )
        .await
    }
}

/// Decides what happens after a reused connection failed without a response: `Ok(false)` to send
/// the request because the server didn't process it, `Ok(true)` to send it a second time because
/// that does no harm, or the error.
fn resend_after(plan: &RequestPlan, err: EngineError) -> Result<bool, EngineError> {
    match err {
        EngineError::NotSent(_) | EngineError::Refused(_) => Ok(false),
        EngineError::ConnectionClosed(_) | EngineError::Transport(_)
            if plan.request.is_repeatable() && plan.options.safety_class == SafetyClass::Safe =>
        {
            Ok(true)
        }
        err => Err(err),
    }
}

/// The only headers that another host gets after a redirect. Any other could be a credential.
const FOR_ANY_HOST: [&[u8]; 4] = [b"accept", b"accept-encoding", b"accept-language", b"user-agent"];

/// The request that a browser sends after a redirect.
fn redirected(plan: &RequestPlan, status: u16, location: &str) -> Result<RequestPlan, EngineError> {
    let bad = |e: url::ParseError| EngineError::InvalidTarget(format!("redirect to {location}: {e}"));
    let to = Url::parse(&plan.effective_url()).and_then(|base| base.join(location)).map_err(bad)?;
    let (mut target, path) = Target::from_url(to.as_str())?;
    let same_origin = target.scheme == plan.target.scheme
        && target.host.eq_ignore_ascii_case(&plan.target.host)
        && target.port == plan.target.port;
    if same_origin {
        target = plan.target.clone();
    } else {
        target.protocol = plan.target.protocol;
    }

    let WireRequest::Structured { method, version, headers, body, fixups, .. } = &plan.request else {
        return Err(EngineError::InvalidTarget("a raw request can't be redirected".into()));
    };
    let repeat = matches!(status, 307 | 308) || matches!(&method[..], b"GET" | b"HEAD");
    let keep_all = same_origin
        || matches!(plan.options.redirects, RedirectPolicy::Follow { preserve_auth_cross_origin: true, .. });
    let headers = headers
        .iter()
        .filter(|h| {
            let is = |name: &[u8]| h.name_eq_ignore_ascii_case(name);
            let of_body = h.name.to_ascii_lowercase().starts_with(b"content-") || is(b"transfer-encoding");
            !is(b"host") && if of_body { repeat } else { keep_all || FOR_ANY_HOST.iter().any(|n| is(n)) }
        })
        .cloned()
        .collect();
    Ok(RequestPlan {
        target,
        request: WireRequest::Structured {
            method: if repeat { method.clone() } else { Bytes::from_static(b"GET") },
            target: path,
            version: version.clone(),
            headers,
            body: if repeat { body.clone() } else { Bytes::new() },
            fixups: FixupPolicy { inject_host_if_missing: true, ..fixups.clone() },
        },
        derived_fields: if keep_all { plan.derived_fields.clone() } else { Vec::new() },
        options: plan.options.clone(),
        attribution: plan.attribution.clone(),
    })
}
