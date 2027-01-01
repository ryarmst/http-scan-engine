//! Shared daemon state: engine, SQLite store, active jobs, interactive managed sessions,
//! and real-time WebSocket broadcast bus.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::time::Duration;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use engine_client::expand::DEFAULT_MAX_JOB_REQUESTS;
use engine_client::{
    Deleted, Purged,
    DefaultHttpEngine, ExchangeQueryFilter, ExchangeSink, FanoutSink, HttpEngine, HttpEngineBuilder, JobHandle,
    ProgramJobConfig, SqliteSink,
};
use engine_core::{
    EngineError, EngineEvent, ExchangeRecord, JobId, JobSnapshot, JobState, PauseReason,
    RatePolicy, RequestPlan, SafetyPolicy, ScanJobSpec, ScopeGuardrail, SessionSlotState,
    SessionSlotUpdate,
    SyncStrategy, WorkloadSpec,
};
use engine_script::{LuauRuntime, ScriptRuntime};
use engine_ws::{WsConnectOptions, WsHandshakeInfo, WsSession};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{broadcast, Mutex};
use ulid::Ulid;

/// Jobs that have ended stay in memory for their session slots. The others are known from the database.
const ENDED_JOBS_IN_MEMORY: usize = 100;

#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub auth_token: String,
    pub allowed_origins: Vec<String>,
    pub sqlite_path: Option<String>,
    pub max_idle_per_host: usize,
    pub max_streams_per_h2_conn: usize,
    pub max_streams_per_h3_conn: usize,
    /// `jobs.create` refuses a job with more requests.
    pub max_job_requests: u64,
    /// `/rpc` refuses a larger request. Payload lists and jobs with their requests written out come this way.
    pub max_request_bytes: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            auth_token: uuid::Uuid::new_v4().simple().to_string(),
            allowed_origins: vec![
                "http://localhost:5173".into(),
                "http://127.0.0.1:5173".into(),
            ],
            sqlite_path: None,
            max_idle_per_host: 64,
            max_streams_per_h2_conn: 100,
            max_streams_per_h3_conn: 100,
            max_job_requests: DEFAULT_MAX_JOB_REQUESTS,
            max_request_bytes: 256 * 1024 * 1024,
        }
    }
}

/// The state of a job. That it has ended is stored before anyone is told, because a client may stop the daemon then.
async fn status_of(sqlite: &SqliteSink, stored: &Mutex<HashSet<JobId>>, job: &JobHandle) -> Result<JobSnapshot, EngineError> {
    // Held until the state is stored, so that an older one never replaces a newer one.
    let mut stored = stored.lock().await;
    let is_last = job.is_done();
    let now = job.status().await;
    if now.state.has_ended() && !stored.contains(&job.id()) {
        sqlite.save_snapshot(&now)?;
        if is_last {
            stored.insert(job.id());
        }
    }
    Ok(now)
}

/// Real-time message broadcast to subscribed WebSocket clients.
#[derive(Clone, Debug)]
pub enum BusMessage {
    Event {
        job_id: String,
        channel: &'static str,
        event: EngineEvent,
    },
    Exchange {
        job_id: String,
        summary: LiveExchangeSummary,
        full: Arc<ExchangeRecord>,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LiveExchangeSummary {
    pub exchange_id: String,
    pub job_id: Option<String>,
    pub sequence: u64,
    pub session_slot: Option<String>,
    pub interaction_id: Option<String>,
    pub state_id: Option<String>,
    pub is_baseline: bool,
    pub status_code: Option<u16>,
    pub protocol: String,
    pub ttfb_us: Option<u64>,
    pub total_us: u64,
    pub response_body_bytes: u64,
    pub body_sha256: String,
    pub trigger_hits: Vec<String>,
    pub error_kind: Option<String>,
    pub resent: bool,
}

impl From<&ExchangeRecord> for LiveExchangeSummary {
    fn from(r: &ExchangeRecord) -> Self {
        Self {
            exchange_id: r.exchange_id.prefixed(),
            job_id: r.job_id.map(|j| j.prefixed()),
            sequence: r.sequence,
            session_slot: r.session_slot.clone(),
            interaction_id: r.attribution.interaction_id.clone(),
            state_id: r.attribution.state_id.clone(),
            is_baseline: r.attribution.is_baseline,
            status_code: r.metrics.status_code,
            protocol: r.metrics.protocol.as_str().to_string(),
            ttfb_us: r.metrics.timings.ttfb.map(|d| d.as_micros() as u64),
            total_us: r.metrics.timings.total.as_micros() as u64,
            response_body_bytes: r.metrics.response_body_decoded_bytes,
            body_sha256: r
                .metrics
                .body_sha256
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect(),
            trigger_hits: r
                .trigger_hits
                .iter()
                .map(|h| h.rule_id.clone())
                .collect(),
            error_kind: r.error.as_ref().map(|e| e.kind.clone()),
            resent: r.resent,
        }
    }
}

/// Sink adapter forwarding exchanges and events onto the daemon's WebSocket broadcast bus.
struct BusSink {
    job_id_str: String,
    tx: broadcast::Sender<BusMessage>,
}

#[async_trait]
impl ExchangeSink for BusSink {
    async fn on_exchange(&self, record: Arc<ExchangeRecord>) -> Result<(), EngineError> {
        let summary = LiveExchangeSummary::from(&*record);
        let _ = self.tx.send(BusMessage::Exchange {
            job_id: self.job_id_str.clone(),
            summary,
            full: record,
        });
        Ok(())
    }

    async fn on_event(&self, event: &EngineEvent) -> Result<(), EngineError> {
        let channel = match event {
            EngineEvent::JobLifecycle { .. } => "lifecycle",
            EngineEvent::SafetyAlert { .. }
            | EngineEvent::SlotAuthExpired { .. }
            | EngineEvent::SlotResumed { .. } => "safety",
            EngineEvent::Telemetry { .. } | EngineEvent::AutoTuneAdjusted { .. } => "telemetry",
            EngineEvent::TriggerMatched { .. } => "exchanges",
        };
        let _ = self.tx.send(BusMessage::Event {
            job_id: self.job_id_str.clone(),
            channel,
            event: event.clone(),
        });
        Ok(())
    }
}

/// Runs work on the database that can take a while, without holding up requests.
pub(crate) async fn blocking<T: Send + 'static>(work: impl FnOnce() -> Result<T, EngineError> + Send + 'static) -> Result<T, EngineError> {
    tokio::task::spawn_blocking(work)
        .await
        .unwrap_or_else(|e| Err(EngineError::Batch(format!("storage task panicked: {e}"))))
}

/// Interactive managed session driven externally by a Python/TS Orchestrator or agent.
pub struct ManagedSession {
    pub session_id: String,
    pub job_id: JobId,
    pub name: String,
    /// Held to the limits of the session.
    engine: DefaultHttpEngine,
    pub sequence: AtomicU64,
    pub completed: AtomicU64,
}

pub type SharedWsSession = Arc<Mutex<Box<dyn WsSession>>>;

pub struct ServerState {
    pub config: ServerConfig,
    pub engine: DefaultHttpEngine,
    pub sqlite: Arc<SqliteSink>,
    pub luau: LuauRuntime,
    pub bus_tx: broadcast::Sender<BusMessage>,
    pub jobs: Mutex<HashMap<String, Arc<JobHandle>>>,
    /// Jobs whose last state is stored.
    stored: Arc<Mutex<HashSet<JobId>>>,
    pub sessions: Mutex<HashMap<String, Arc<ManagedSession>>>,
    pub ws_sessions: Mutex<HashMap<String, SharedWsSession>>,
}

impl ServerState {
    pub fn new(config: ServerConfig) -> Result<Arc<Self>, EngineError> {
        let engine = HttpEngineBuilder::new()
            .with_max_idle_per_host(config.max_idle_per_host)
            .with_max_streams_per_h2_conn(config.max_streams_per_h2_conn)
            .with_max_streams_per_h3_conn(config.max_streams_per_h3_conn)
            .with_max_job_requests(config.max_job_requests)
            .build()?;
        let sqlite = match &config.sqlite_path {
            Some(path) => Arc::new(SqliteSink::open(path)?),
            None => Arc::new(SqliteSink::open_in_memory()?),
        };
        sqlite.mark_interrupted()?;
        // Finishes a deletion that the last daemon had no time for. `storage.purge` shows whether it worked.
        let _ = sqlite.purge();
        let (bus_tx, _) = broadcast::channel(1024);

        Ok(Arc::new(Self {
            config,
            engine,
            sqlite,
            luau: LuauRuntime::new(),
            bus_tx,
            jobs: Mutex::new(HashMap::new()),
            stored: Arc::default(),
            sessions: Mutex::new(HashMap::new()),
            ws_sessions: Mutex::new(HashMap::new()),
        }))
    }

    pub async fn open_ws(
        &self,
        target: &engine_core::Target,
        path: &str,
        ws_opts: WsConnectOptions,
        conn_opts: engine_core::ConnectOptions,
    ) -> Result<(String, WsHandshakeInfo), EngineError> {
        let ws = self
            .engine
            .connect_ws(target, path, ws_opts, conn_opts)
            .await?;
        let handshake = ws.handshake().clone();
        let ws_id = format!("ws_{}", Ulid::new());
        self.ws_sessions
            .lock()
            .await
            .insert(ws_id.clone(), Arc::new(Mutex::new(ws)));
        Ok((ws_id, handshake))
    }

    pub async fn get_ws(&self, ws_id: &str) -> Option<SharedWsSession> {
        self.ws_sessions.lock().await.get(ws_id).cloned()
    }

    pub async fn close_ws(&self, ws_id: &str, code: u16, reason: &str) -> Result<bool, EngineError> {
        if let Some(ws) = self.ws_sessions.lock().await.remove(ws_id) {
            ws.lock().await.close(code, reason).await?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub async fn create_job(&self, mut spec: ScanJobSpec) -> Result<(String, JobSnapshot), EngineError> {
        let job_id = spec.job_id.unwrap_or_default();
        spec.job_id = Some(job_id);
        let job_id_str = job_id.prefixed();

        let bus_sink = Arc::new(BusSink {
            job_id_str: job_id_str.clone(),
            tx: self.bus_tx.clone(),
        });
        let fanout = Arc::new(FanoutSink::new(vec![self.sqlite.clone(), bus_sink]));

        let name = spec.name.clone();
        // Requests, payloads, session slots and proxies can hold credentials, so they aren't saved.
        let spec_json = json!({
            "schema_version": spec.schema_version,
            "name": spec.name,
            "metadata": spec.metadata,
            "rate": spec.rate,
            "safety": spec.safety,
            "retention": spec.retention,
        })
        .to_string();

        let handle = match spec.workload {
            WorkloadSpec::Script(script_spec) => {
                let program = self.luau.compile(script_spec)?;
                let cfg = ProgramJobConfig::new(spec.name)
                    .with_job_id(job_id)
                    .with_rate(spec.rate)
                    .with_safety(spec.safety)
                    .with_session_slots(spec.session_slots)
                    .with_execution(spec.execution)
                    .with_retention(spec.retention)
                    .with_triggers(spec.triggers)
                    .with_payload_sets(spec.payload_sets);
                self.engine.start_program(cfg, program, fanout).await?
            }
            _ => self.engine.start_job(spec, fanout).await?,
        };
        // Saved once the job has started, so that a refused job leaves no checkpoint behind.
        let handle = Arc::new(handle);
        let snap = handle.status().await;
        let saved = self
            .sqlite
            .save_checkpoint(job_id, &name, "running", 0, &spec_json)
            .and_then(|()| self.sqlite.save_snapshot(&snap));
        if let Err(e) = saved {
            // After a restart nobody would know about this job, so it must not go on.
            handle.cancel().await?;
            return Err(e);
        }
        let (sqlite, stored, job) = (self.sqlite.clone(), self.stored.clone(), handle.clone());
        tokio::spawn(async move {
            job.ended().await;
            let _ = status_of(&sqlite, &stored, &job).await;
        });

        let canonical_id = handle.id().prefixed();
        debug_assert_eq!(canonical_id, job_id_str);
        let mut jobs = self.jobs.lock().await;
        jobs.insert(canonical_id.clone(), handle);
        let mut stored = self.stored.lock().await;
        let mut ended: Vec<JobId> = jobs.values().map(|h| h.id()).filter(|id| stored.contains(id)).collect();
        ended.sort_unstable();
        for id in ended.iter().rev().skip(ENDED_JOBS_IN_MEMORY) {
            jobs.remove(&id.prefixed());
            stored.remove(id);
        }
        Ok((canonical_id, snap))
    }

    pub async fn get_job(&self, job_id: &str) -> Option<Arc<JobHandle>> {
        let job_id = job_id.parse::<JobId>().ok()?.prefixed();
        self.jobs.lock().await.get(&job_id).cloned()
    }

    /// The job's ID as its results are stored. An unknown job is an error, because its results
    /// would otherwise look like those of a job that found nothing.
    pub async fn stored_job_id(&self, job_id: &str) -> Result<String, EngineError> {
        let id = job_id.parse::<JobId>()?.prefixed();
        let known = self.jobs.lock().await.contains_key(&id)
            || self.sessions.lock().await.values().any(|s| s.job_id.prefixed() == id)
            || self.sqlite.load_checkpoint(&id)?.is_some()
            || !self
                .sqlite
                .query_summaries(&ExchangeQueryFilter {
                    job_id: Some(id.clone()),
                    limit: Some(1),
                    ..Default::default()
                })?
                .is_empty();
        match known {
            true => Ok(id),
            false => Err(EngineError::NotFound(format!("job not found: {job_id}"))),
        }
    }

    async fn status(&self, job: &JobHandle) -> Result<JobSnapshot, EngineError> {
        status_of(&self.sqlite, &self.stored, job).await
    }

    /// A job of this daemon, or the last state of one from before a restart.
    pub async fn job_status(&self, job_id: &str) -> Result<Option<JobSnapshot>, EngineError> {
        if let Some(h) = self.get_job(job_id).await {
            return Ok(Some(self.status(&h).await?));
        }
        let Ok(id) = job_id.parse::<JobId>() else { return Ok(None) };
        Ok(self.sqlite.stored_snapshots(Some(&id.prefixed()))?.pop())
    }

    /// Every job, the oldest first, with those from before a restart.
    pub async fn list_jobs(&self) -> Result<Vec<JobSnapshot>, EngineError> {
        let handles: Vec<Arc<JobHandle>> = self.jobs.lock().await.values().cloned().collect();
        let mut out: BTreeMap<String, JobSnapshot> = self
            .sqlite
            .stored_snapshots(None)?
            .into_iter()
            .map(|s| (s.job_id.prefixed(), s))
            .collect();
        for h in handles {
            out.insert(h.id().prefixed(), self.status(&h).await?);
        }
        Ok(out.into_values().collect())
    }

    /// Deletes a job that has ended, with its results except those in `keep`.
    pub async fn delete_job(&self, job_id: &str, keep: Vec<String>) -> Result<(Deleted, Purged), EngineError> {
        let id = self.stored_job_id(job_id).await?;
        let open = self.sessions.lock().await.values().any(|s| s.job_id.prefixed() == id);
        let running = match self.get_job(&id).await {
            // Its state shows a moment before the last work is done, and a cancelled job still waits for responses.
            Some(h) if h.status().await.state.has_ended() => tokio::time::timeout(Duration::from_secs(1), h.ended()).await.is_err(),
            Some(h) => !h.is_done(),
            None => false,
        };
        if open || running {
            return Err(EngineError::InvalidTarget(format!("{id} hasn't ended, so it can't be deleted")));
        }
        let (sqlite, stored) = (self.sqlite.clone(), id.clone());
        let done = blocking(move || {
            let deleted = sqlite.delete_job(&stored, &keep)?;
            Ok((deleted, sqlite.purge()?))
        })
        .await?;
        if let Some(h) = self.jobs.lock().await.remove(&id) {
            self.stored.lock().await.remove(&h.id());
        }
        Ok(done)
    }

    pub async fn purge(&self) -> Result<Purged, EngineError> {
        let sqlite = self.sqlite.clone();
        blocking(move || sqlite.purge()).await
    }

    pub async fn pause_job(&self, job_id: &str, reason: Option<String>) -> Result<JobSnapshot, EngineError> {
        let h = self
            .get_job(job_id)
            .await
            .ok_or_else(|| EngineError::NotFound(format!("job not found: {job_id}")))?;
        h.pause(PauseReason::operator(
            reason.unwrap_or_else(|| "paused via control plane".into()),
        ))
        .await?;
        self.status(&h).await
    }

    pub async fn resume_job(&self, job_id: &str) -> Result<JobSnapshot, EngineError> {
        let h = self
            .get_job(job_id)
            .await
            .ok_or_else(|| EngineError::NotFound(format!("job not found: {job_id}")))?;
        h.resume().await?;
        self.status(&h).await
    }

    pub async fn update_job_rate(&self, job_id: &str, rate: RatePolicy) -> Result<(), EngineError> {
        let h = self
            .get_job(job_id)
            .await
            .ok_or_else(|| EngineError::NotFound(format!("job not found: {job_id}")))?;
        h.update_rate(rate).await
    }

    pub async fn update_job_session_slot(
        &self,
        job_id: &str,
        slot_id: &str,
        update: SessionSlotUpdate,
        auto_resume_slot: bool,
    ) -> Result<(), EngineError> {
        let h = self
            .get_job(job_id)
            .await
            .ok_or_else(|| EngineError::NotFound(format!("job not found: {job_id}")))?;
        h.update_session_slot(slot_id, update, auto_resume_slot)
            .await
    }

    pub async fn job_session_slot(&self, job_id: &str, slot_id: &str) -> Result<SessionSlotState, EngineError> {
        let h = self
            .get_job(job_id)
            .await
            .ok_or_else(|| EngineError::NotFound(format!("job not found: {job_id}")))?;
        h.session_slot(slot_id).await
    }

    pub async fn cancel_job(&self, job_id: &str) -> Result<JobSnapshot, EngineError> {
        let h = self
            .get_job(job_id)
            .await
            .ok_or_else(|| EngineError::NotFound(format!("job not found: {job_id}")))?;
        h.cancel().await?;
        self.status(&h).await
    }

    // --- Interactive Managed Sessions ---

    pub async fn open_session(
        &self,
        name: String,
        safety: SafetyPolicy,
    ) -> Result<(String, String), EngineError> {
        let guardrail = ScopeGuardrail::new(
            &safety.scope_allowlist,
            &safety.scope_excludes,
            safety.max_safety_class,
        )?;
        let session_id = format!("sess_{}", Ulid::new());
        let job_id = JobId::new();
        let sess = Arc::new(ManagedSession {
            session_id: session_id.clone(),
            job_id,
            name,
            engine: self.engine.within(guardrail),
            sequence: AtomicU64::new(0),
            completed: AtomicU64::new(0),
        });
        self.sessions
            .lock()
            .await
            .insert(session_id.clone(), sess);
        let _ = self.bus_tx.send(BusMessage::Event {
            job_id: job_id.prefixed(),
            channel: "lifecycle",
            event: EngineEvent::JobLifecycle {
                job_id,
                state: JobState::Running,
                reason: Some(format!("interactive session {session_id} opened")),
                ts: Utc::now(),
            },
        });
        Ok((session_id, job_id.prefixed()))
    }

    pub async fn session_send(
        &self,
        session_id: &str,
        plan: RequestPlan,
    ) -> Result<ExchangeRecord, EngineError> {
        let sess = self
            .sessions
            .lock()
            .await
            .get(session_id)
            .cloned()
            .ok_or_else(|| EngineError::NotFound(format!("session not found: {session_id}")))?;

        self.engine
            .rate_budgets()
            .acquire(&plan.target.host, plan.options.session_slot.as_deref())
            .await;

        let mut rec = sess.engine.send(plan).await?;
        rec.job_id = Some(sess.job_id);
        rec.sequence = sess.sequence.fetch_add(1, Ordering::Relaxed);
        sess.completed.fetch_add(1, Ordering::Relaxed);

        let arc = Arc::new(rec.clone());
        self.sqlite.on_exchange(arc.clone()).await?;
        let _ = self.bus_tx.send(BusMessage::Exchange {
            job_id: sess.job_id.prefixed(),
            summary: LiveExchangeSummary::from(&rec),
            full: arc,
        });
        Ok(rec)
    }

    pub async fn session_batch(
        &self,
        session_id: &str,
        strategy: SyncStrategy,
        items: Vec<RequestPlan>,
    ) -> Result<engine_core::BatchResult, EngineError> {
        let sess = self
            .sessions
            .lock()
            .await
            .get(session_id)
            .cloned()
            .ok_or_else(|| EngineError::NotFound(format!("session not found: {session_id}")))?;

        // The budgets hold for every request of the daemon, as they do for `sessions.send`.
        for item in &items {
            self.engine
                .rate_budgets()
                .acquire(&item.target.host, item.options.session_slot.as_deref())
                .await;
        }
        let mut gate = sess.engine.batch(strategy);
        for item in items {
            gate.queue(item);
        }
        let mut res = gate.release().await?;
        for ex in &mut res.exchanges {
            ex.job_id = Some(sess.job_id);
            ex.sequence = sess.sequence.fetch_add(1, Ordering::Relaxed);
            sess.completed.fetch_add(1, Ordering::Relaxed);
            let arc = Arc::new(ex.clone());
            self.sqlite.on_exchange(arc.clone()).await?;
            let _ = self.bus_tx.send(BusMessage::Exchange {
                job_id: sess.job_id.prefixed(),
                summary: LiveExchangeSummary::from(&*ex),
                full: arc,
            });
        }
        Ok(res)
    }

    pub async fn close_session(&self, session_id: &str) -> Result<u64, EngineError> {
        let sess = self
            .sessions
            .lock()
            .await
            .remove(session_id)
            .ok_or_else(|| EngineError::NotFound(format!("session not found: {session_id}")))?;
        let completed = sess.completed.load(Ordering::Relaxed);
        let _ = self.bus_tx.send(BusMessage::Event {
            job_id: sess.job_id.prefixed(),
            channel: "lifecycle",
            event: EngineEvent::JobLifecycle {
                job_id: sess.job_id,
                state: JobState::Completed,
                reason: Some(format!("interactive session {session_id} closed")),
                ts: Utc::now(),
            },
        });
        Ok(completed)
    }
}
