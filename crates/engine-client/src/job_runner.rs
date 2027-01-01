//! Managed Scan Job Runner, `JobHandle`, `ScanContext`, and `ScanProgram` trait.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use engine_core::{
    apply_derived_fields, evaluate_all_criteria, validate_criterion, AppliedPayload, BatchResult,
    ConnectOptions, EngineError, EngineEvent, EvalContext, ExchangeId, FlowSpec, PayloadSource, RunFailure,
    ExchangeRecord, ExecutionPolicy, JobId, JobSnapshot, JobState, JobSummary, MaterializeContext, PauseReason,
    RatePolicy, RequestOptions, RequestBudget, RequestPlan, RetentionPolicy, SafetyPolicy,
    ScanJobSpec, ScopeGuardrail, SessionSlotState, SessionSlotUpdate,
    SkippedTarget, SyncStrategy, Target, TriggerAction,
    TriggerHit, TriggerRule, WorkloadSpec,
};
use tokio::sync::{broadcast, watch, Mutex, Notify};
use tokio::task::JoinSet;

use crate::batch::{failed_exchange, RequestBatch};
use crate::engine::DefaultHttpEngine;
use crate::expand::{applied, insert, resolve_payload_sets, Expansion, PayloadList, PayloadSets, Payloads};
pub use crate::expand::ExpandedJob;
use crate::flow::{execute_flow_spec, execute_flow_steps, FlowRun};
use crate::pinned::PinnedConnection;
use crate::rate::{
    AutoTuneController, DynamicConcurrencyGate, JobRateLimiter, PayloadStore, RateBudgetManager,
};
use crate::retention::Keep;
use crate::safety::{HealthDecision, HealthMonitor};
use crate::session::{check_origins, SessionSlotManager, SlotObserveOutcome};
use crate::sinks::ExchangeSink;
use crate::HttpEngine;

/// How many runs of a flow are described in a job's snapshot if they failed.
const MOST_RUN_FAILURES: usize = 100;

/// Which answers the health monitor compares with each other.
fn baseline_key(plan: &RequestPlan) -> String {
    plan.options
        .baseline_key
        .clone()
        .or_else(|| plan.attribution.interaction_id.clone())
        .unwrap_or_else(|| {
            let m = plan
                .request
                .method_bytes()
                .map(|b| String::from_utf8_lossy(b).into_owned())
                .unwrap_or_else(|| "REQ".into());
            format!("{}:{}", m, plan.target.origin_url())
        })
}

/// Programmatic scan trait executed inside a managed `ScanContext`.
#[async_trait]
pub trait ScanProgram: Send + Sync {
    async fn run(&self, ctx: ScanContext) -> Result<(), EngineError>;
}

struct JobControlInner {
    job_id: JobId,
    name: String,
    engine: DefaultHttpEngine,
    sink: Arc<dyn ExchangeSink>,
    events_tx: broadcast::Sender<EngineEvent>,
    rate_limiter: JobRateLimiter,
    concurrency_gate: DynamicConcurrencyGate,
    auto_tune: Mutex<Option<AutoTuneController>>,
    rate_budgets: RateBudgetManager,
    slots: SessionSlotManager,
    health: Mutex<HealthMonitor>,
    guardrail: ScopeGuardrail,
    budget: Arc<RequestBudget>,
    triggers: Vec<TriggerRule>,
    payload_sets: PayloadSets,
    default_derived: Vec<engine_core::DerivedField>,
    safety_policy: SafetyPolicy,
    retention: RetentionPolicy,

    state: Mutex<(JobState, Option<PauseReason>)>,
    pause_notify: Notify,
    cancelled: AtomicBool,
    aborted: AtomicBool,

    completed: AtomicU64,
    total: Option<u64>,
    failed: AtomicU64,
    blocked: AtomicU64,
    skipped_targets: Vec<SkippedTarget>,
    failed_runs: AtomicU64,
    run_failures: Mutex<Vec<RunFailure>>,
    error: Mutex<Option<String>>,
    trigger_hits: AtomicU64,
    sequence: AtomicU64,
    /// Set once nothing more is sent or stored. A cancelled job has its state earlier.
    done: watch::Sender<bool>,

    job_vars: Mutex<BTreeMap<String, String>>,
    named_gates: Mutex<HashMap<String, Vec<RequestPlan>>>,
}

impl JobControlInner {
    async fn emit(&self, event: EngineEvent) {
        let _ = self.events_tx.send(event.clone());
        let _ = self.sink.on_event(&event).await;
    }

    /// Changes the state of a job that hasn't ended. Gives whether it did. After the end, a pause or a resume would
    /// make the job look unfinished for good, and a cancel would hide how it really ended.
    async fn set_state(&self, new_state: JobState, reason: Option<PauseReason>) -> bool {
        {
            let mut state = self.state.lock().await;
            if state.0.has_ended() || self.winding_down() {
                return false;
            }
            *state = (new_state, reason.clone());
        }
        self.announce(new_state, reason).await;
        true
    }

    /// Whether the job was cancelled or aborted, and only waits for the requests that it had already sent.
    fn winding_down(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst) || self.aborted.load(Ordering::SeqCst)
    }

    /// Stops the job from sending more. The caller has set `cancelled` or `aborted`. The state stays `Running` with
    /// the reason until `finish` has stored the last record, so that a state which has ended means that nothing more
    /// is sent or stored. Clients read the results as soon as they see such a state.
    async fn wind_down(&self, reason: PauseReason) {
        {
            let mut state = self.state.lock().await;
            if state.0.has_ended() {
                return;
            }
            *state = (JobState::Running, Some(reason.clone()));
        }
        self.announce(JobState::Running, Some(reason)).await;
    }

    /// Sets the final state. Only `finish` does, once the sink has everything.
    async fn set_final_state(&self, new_state: JobState, reason: Option<PauseReason>) {
        *self.state.lock().await = (new_state, reason.clone());
        self.announce(new_state, reason).await;
    }

    /// Ends the job if a request was refused because of `max_requests`.
    async fn stop_at_limit(&self) {
        if let Some(most) = self.budget.exhausted() {
            if !self.winding_down() && !self.aborted.swap(true, Ordering::SeqCst) {
                self.wind_down(PauseReason::request_limit(most)).await;
            }
        }
    }

    async fn announce(&self, new_state: JobState, reason: Option<PauseReason>) {
        let detail = reason.map(|r| format!("{}: {}", r.source, r.detail));
        self.emit(EngineEvent::JobLifecycle {
            job_id: self.job_id,
            state: new_state,
            reason: detail,
            ts: Utc::now(),
        })
        .await;
        if new_state != JobState::Paused {
            self.pause_notify.notify_waiters();
        }
    }

    async fn snapshot(&self) -> JobSnapshot {
        let (state, pause_reason) = self.state.lock().await.clone();
        let eff_rps = self.rate_limiter.effective_rps().await;
        let mut health = self.health.lock().await.snapshot(eff_rps);
        health.current_concurrency = Some(self.concurrency_gate.limit());
        if let Some(at) = self.auto_tune.lock().await.as_ref() {
            let obs = at.last_observed_rps();
            if obs > 0.0 {
                health.observed_rps = Some(obs);
            }
        }
        let paused_slots = self.slots.paused_slots().await;
        JobSnapshot {
            job_id: self.job_id,
            name: self.name.clone(),
            state,
            pause_reason,
            error: self.error.lock().await.clone(),
            completed: self.completed.load(Ordering::Relaxed),
            total: self.total,
            failed: self.failed.load(Ordering::Relaxed),
            blocked: self.blocked.load(Ordering::Relaxed),
            sent: self.budget.sent(),
            skipped_targets: self.skipped_targets.clone(),
            failed_runs: self.failed_runs.load(Ordering::Relaxed),
            run_failures: self.run_failures.lock().await.clone(),
            trigger_hits: self.trigger_hits.load(Ordering::Relaxed),
            paused_slots,
            health,
        }
    }

    /// Ends the job. Every job task finishes here, so that none is left looking like it still runs.
    async fn finish(
        &self,
        result: Result<(), EngineError>,
        start: Instant,
    ) -> Result<JobSummary, EngineError> {
        // A script can go on after a refused request, and then end like any other.
        self.stop_at_limit().await;
        // A job whose results could not all be stored hasn't done its work, whatever it sent.
        let stored = self.sink.finish_job(self.job_id).await;
        // With an error of the job itself, both are told: the error must not hide that results are missing.
        let lost = stored.err().map(|e| e.to_string());
        let result = match (result, &lost) {
            (Ok(()), Some(lost)) => Err(EngineError::Batch(lost.clone())),
            (Err(e), Some(lost)) => Err(EngineError::Batch(format!("{e}; and {lost}"))),
            (result, None) => result,
        };
        // A job that was stopped keeps its state and its reason, and says this in `error`.
        if let Some(lost) = &lost {
            *self.error.lock().await = Some(lost.clone());
        }
        let (final_state, err) = if self.cancelled.load(Ordering::SeqCst) {
            (JobState::Cancelled, None)
        } else if self.aborted.load(Ordering::SeqCst) {
            (JobState::Aborted, None)
        } else {
            match result {
                Ok(()) => (JobState::Completed, None),
                Err(e) => (JobState::Failed, Some(e)),
            }
        };
        if let Some(e) = err {
            let message = e.to_string();
            *self.error.lock().await = Some(message.clone());
            self.set_final_state(
                final_state,
                Some(PauseReason {
                    source: "error".into(),
                    detail: message,
                }),
            )
            .await;
            self.done.send_replace(true);
            return Err(e);
        }
        // Why it was cancelled or aborted stays with the state.
        let reason = match final_state {
            JobState::Completed => None,
            _ => self.state.lock().await.1.clone(),
        };
        self.set_final_state(final_state, reason).await;
        self.done.send_replace(true);
        Ok(JobSummary {
            job_id: self.job_id,
            name: self.name.clone(),
            final_state,
            completed: self.completed.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
            blocked: self.blocked.load(Ordering::Relaxed),
            trigger_hits: self.trigger_hits.load(Ordering::Relaxed),
            duration: start.elapsed(),
        })
    }
}

/// Runs a job's work in a task of its own, so that a panic reaches `finish` as an error.
async fn catch_panic(
    work: impl std::future::Future<Output = Result<(), EngineError>> + Send + 'static,
) -> Result<(), EngineError> {
    tokio::spawn(work)
        .await
        .unwrap_or_else(|e| Err(EngineError::Batch(format!("job task panicked: {e}"))))
}

/// Unified host execution context shared by declarative workloads, native Rust `ScanProgram`s,
/// and future sandboxed scripts (`engine-script`).
#[derive(Clone)]
pub struct ScanContext {
    inner: Arc<JobControlInner>,
}

impl ScanContext {
    /// Cooperatively wait while the job is paused; returns `Err(ConnectionClosed("cancelled"))`
    /// if the job was cancelled or aborted.
    pub async fn checkpoint(&self) -> Result<(), EngineError> {
        loop {
            self.still_going()?;
            let notified = self.inner.pause_notify.notified();
            let is_paused = self.inner.state.lock().await.0 == JobState::Paused;
            if !is_paused {
                return Ok(());
            }
            notified.await;
        }
    }

    pub(crate) async fn stop_at_limit(&self) {
        self.inner.stop_at_limit().await;
    }

    /// Ends once the job was cancelled or aborted.
    async fn stopped(&self) {
        loop {
            let notified = self.inner.pause_notify.notified();
            if self.still_going().is_err() {
                return;
            }
            notified.await;
        }
    }

    /// Waits until the slot is renewed, or the job is stopped. Nobody renews the slot of a stopped job.
    async fn wait_for_slot(&self, slot_id: &str) {
        tokio::select! {
            () = self.inner.slots.wait_until_active(slot_id) => {}
            () = self.stopped() => {}
        }
    }

    pub async fn set_job_var(&self, key: String, val: String) {
        self.inner
            .job_vars
            .lock()
            .await
            .insert(format!("job.{key}"), val);
    }

    pub async fn vars_snapshot(&self) -> BTreeMap<String, String> {
        self.inner.job_vars.lock().await.clone()
    }

    pub async fn emit_tag(&self, exchange_id: ExchangeId, tag: &str, pin: bool) {
        self.inner.trigger_hits.fetch_add(1, Ordering::Relaxed);
        self.inner
            .emit(EngineEvent::TriggerMatched {
                job_id: self.inner.job_id,
                exchange_id,
                rule_id: tag.to_string(),
                action: if pin {
                    TriggerAction::PinEvidence
                } else {
                    TriggerAction::TagOnly
                },
                ts: Utc::now(),
            })
            .await;
    }

    pub async fn pause_slot_or_job(
        &self,
        slot_id: Option<String>,
        reason: String,
        trigger_id: String,
    ) {
        if let Some(sid) = slot_id {
            if let Some(state_id) = self.inner.slots.pause_slot(&sid, reason.clone()).await {
                self.inner
                    .emit(EngineEvent::SlotAuthExpired {
                        job_id: self.inner.job_id,
                        slot_id: sid.clone(),
                        state_id,
                        reason,
                        ts: Utc::now(),
                    })
                    .await;
                self.wait_for_slot(&sid).await;
                return;
            }
        }
        self.inner
            .set_state(JobState::Paused, Some(PauseReason::safety(trigger_id, reason)))
            .await;
    }

    /// See [`HttpEngine::connect`] about the scope.
    pub async fn connect(
        &self,
        target: &Target,
        opts: ConnectOptions,
    ) -> Result<Box<dyn PinnedConnection>, EngineError> {
        self.checkpoint().await?;
        self.inner.engine.connect(target, opts).await
    }

    /// Whether the job may send this. It is checked before a connection is opened for it.
    pub(crate) fn check(&self, plan: &RequestPlan) -> Result<(), EngineError> {
        self.inner
            .guardrail
            .check_url_and_safety(&plan.effective_url(), plan.options.safety_class)
    }

    pub fn batch(&self, strategy: SyncStrategy) -> Box<dyn RequestBatch> {
        self.inner.engine.batch(strategy)
    }

    /// Turbo Intruder-style queuing onto a named gate.
    pub async fn queue(&self, plan: RequestPlan, gate: &str) -> Result<(), EngineError> {
        self.checkpoint().await?;
        let prepared = self
            .prepare_plan_for_gate(plan, &BTreeMap::new())
            .await?;
        self.inner
            .named_gates
            .lock()
            .await
            .entry(gate.to_string())
            .or_default()
            .push(prepared);
        Ok(())
    }

    /// Release all requests staged behind `gate` using `strategy`, recording every exchange
    /// into the job's `ExchangeSink`.
    pub async fn open_gate(
        &self,
        gate: &str,
        strategy: SyncStrategy,
    ) -> Result<BatchResult, EngineError> {
        self.checkpoint().await?;
        let items = self
            .inner
            .named_gates
            .lock()
            .await
            .remove(gate)
            .unwrap_or_default();
        self.release_plans(strategy, items).await
    }

    /// Sends prepared plans together and stores a record for each, also if none could be sent.
    pub(crate) async fn release_plans(
        &self,
        strategy: SyncStrategy,
        plans: Vec<RequestPlan>,
    ) -> Result<BatchResult, EngineError> {
        let mut batch = self.batch(strategy);
        for plan in &plans {
            let mut whole = plan.clone();
            Keep::whole(&self.inner.retention, &mut whole.options);
            batch.queue(whole);
        }
        let started = Instant::now();
        match batch.release().await {
            Ok(result) => {
                // The exchanges are in the order of the plans.
                let mut worst = HealthDecision::Continue;
                // Like any other request beyond the limit of the job, those of a gate have no record.
                let sent = |ex: &ExchangeRecord| ex.error.as_ref().is_none_or(|e| !e.is_request_limit());
                for (ex, plan) in result.exchanges.iter().zip(&plans).filter(|(ex, _)| sent(ex)) {
                    let mut ex = ex.clone();
                    worst = worst.or_worse(self.judge(&mut ex, plan, &baseline_key(plan), true).await);
                    self.record(ex, &plan.options).await?;
                }
                self.inner.stop_at_limit().await;
                // They went out together, so the job waits once, and not once for each of them.
                self.apply_health_decision(worst).await;
                if let (Some(plan), true) = (plans.first(), result.exchanges.iter().all(|ex| ex.response.is_none() && sent(ex))) {
                    self.unanswered(&EngineError::Batch("no request of the batch was answered".into()), &plan.options).await;
                }
                Ok(result)
            }
            Err(err) if err.is_request_limit() => {
                self.inner.stop_at_limit().await;
                Err(err)
            }
            Err(err) => {
                let took = started.elapsed();
                for plan in &plans {
                    self.record_failure(plan, Vec::new(), &err, took).await?;
                }
                if let Some(plan) = plans.first() {
                    self.unanswered(&err, &plan.options).await;
                }
                Err(err)
            }
        }
    }

    /// Stores a record for a request that got no response, and counts it as failed or blocked.
    /// Every request a job attempts is accounted for this way. `took` is zero if nothing was sent.
    pub(crate) async fn record_failure(
        &self,
        plan: &RequestPlan,
        applied_payloads: Vec<AppliedPayload>,
        err: &EngineError,
        took: Duration,
    ) -> Result<(), EngineError> {
        let mut rec = failed_exchange(None, 0, plan, err, took);
        rec.applied_payloads = applied_payloads;
        self.record(rec, &plan.options).await
    }

    /// Apply SessionSlot placements & DerivedFields to prepare a `RequestPlan` for a gate.
    pub async fn prepare_plan_for_gate(
        &self,
        mut plan: RequestPlan,
        run_vars: &BTreeMap<String, String>,
    ) -> Result<RequestPlan, EngineError> {
        match self.materialize_for_gate(&mut plan, run_vars).await {
            Ok(()) => Ok(plan),
            Err(err) => {
                self.record_failure(&plan, Vec::new(), &err, Duration::ZERO).await?;
                Err(err)
            }
        }
    }

    async fn materialize_for_gate(
        &self,
        plan: &mut RequestPlan,
        run_vars: &BTreeMap<String, String>,
    ) -> Result<(), EngineError> {
        let mut mat_ctx = MaterializeContext::default();
        for (k, v) in self.inner.job_vars.lock().await.iter() {
            if let Some(stripped) = k.strip_prefix("job.") {
                mat_ctx.job_vars.insert(stripped.to_string(), v.clone());
            }
        }
        for (k, v) in run_vars {
            if let Some(stripped) = k.strip_prefix("run.") {
                mat_ctx.run_vars.insert(stripped.to_string(), v.clone());
            }
        }

        if let Some(slot_id) = plan.options.session_slot.clone() {
            if self.inner.slots.has_slot(&slot_id) {
                let own = self
                    .inner
                    .slots
                    .apply_slot(&slot_id, &plan.target, plan.request.clone(), &mut mat_ctx)
                    .await?;
                plan.request = own.request;
            }
        }

        let mut all_derived = self.inner.default_derived.clone();
        all_derived.extend(std::mem::take(&mut plan.derived_fields));
        if !all_derived.is_empty() {
            plan.request = apply_derived_fields(plan.request.clone(), &all_derived, &mat_ctx)?;
        }

        let url = plan.effective_url();
        self.inner
            .guardrail
            .check_url_and_safety(&url, plan.options.safety_class)
    }

    /// Execute a single request through the full managed pipeline (rate budgets, session slots,
    /// derived fields, safety guardrail, verify-on-expiry retry, triggers, health monitor, sink).
    pub async fn send(&self, plan: RequestPlan) -> Result<ExchangeRecord, EngineError> {
        self.send_with_run_vars(plan, &BTreeMap::new()).await
    }

    pub async fn send_with_run_vars(
        &self,
        plan: RequestPlan,
        run_vars: &BTreeMap<String, String>,
    ) -> Result<ExchangeRecord, EngineError> {
        self.send_with_payloads(plan, Vec::new(), run_vars).await
    }

    pub(crate) async fn send_with_payloads(
        &self,
        base_plan: RequestPlan,
        payloads: Payloads,
        run_vars: &BTreeMap<String, String>,
    ) -> Result<ExchangeRecord, EngineError> {
        let mut attempted = None;
        let options = base_plan.options.clone();
        let sent = self
            .try_send(base_plan, &payloads, run_vars, &mut attempted)
            .await;
        match (sent, attempted) {
            (Ok(rec), _) => {
                self.inner.completed.fetch_add(1, Ordering::Relaxed);
                self.store(rec.clone(), &options).await?;
                Ok(rec)
            }
            // This request wasn't sent, or nobody could check whether its answer only says that the session has ended.
            (Err(err), _) if err.is_request_limit() => {
                self.inner.stop_at_limit().await;
                Err(err)
            }
            (Err(err), Some((plan, started))) => {
                let took = started.map_or(Duration::ZERO, |s| s.elapsed());
                self.record_failure(&plan, applied(&payloads), &err, took).await?;
                Err(err)
            }
            // The job was stopped before this request's turn came.
            (Err(err), None) => Err(err),
        }
    }

    /// `attempted` receives the request as far as it was built, once the job gets to it, and the
    /// time at which the engine began to send it.
    async fn try_send(
        &self,
        base_plan: RequestPlan,
        payloads: &Payloads,
        run_vars: &BTreeMap<String, String>,
        attempted: &mut Option<(RequestPlan, Option<Instant>)>,
    ) -> Result<ExchangeRecord, EngineError> {
        let slot_opt = base_plan.options.session_slot.clone();
        let max_retries = match &slot_opt {
            Some(sid) if self.inner.slots.has_slot(sid) => {
                self.inner.slots.max_auth_retries(sid).await
            }
            _ => 0,
        };
        let mut attempt: u8 = 0;

        loop {
            *attempted = None;
            self.checkpoint().await?;
            *attempted = Some((base_plan.clone(), None));

            // Wait on engine-wide keyed RateBudgets + per-job RPS pacer.
            // A job that is cancelled meanwhile doesn't wait for a turn that it won't use.
            tokio::select! {
                () = async {
                    self.inner.rate_budgets.acquire(&base_plan.target.host, slot_opt.as_deref()).await;
                    self.inner.rate_limiter.acquire_pace().await;
                } => {}
                () = self.stopped() => {}
            }
            // Its turn can come long after the job was paused or cancelled.
            if let Err(stopped) = self.checkpoint().await {
                *attempted = None;
                return Err(stopped);
            }

            // Deterministic Materialization Pipeline:
            // 1. SessionSlot placements + cookies + $slot.* vars
            // 2. Payloads, so that they can change what the slot put there
            // 3. DerivedFields (post-insertion HMAC / timestamp / UUID)
            // 4. Job ScopeGuardrail & SafetyClass check
            let mut plan = base_plan.clone();
            let mut mat_ctx = MaterializeContext::default();
            for (k, v) in self.inner.job_vars.lock().await.iter() {
                if let Some(s) = k.strip_prefix("job.") {
                    mat_ctx.job_vars.insert(s.to_string(), v.clone());
                }
            }
            for (k, v) in run_vars {
                if let Some(s) = k.strip_prefix("run.") {
                    mat_ctx.run_vars.insert(s.to_string(), v.clone());
                }
            }

            let mut session = None;
            if let Some(slot_id) = &slot_opt {
                if self.inner.slots.has_slot(slot_id) {
                    let own = self
                        .inner
                        .slots
                        .apply_slot(slot_id, &plan.target, plan.request.clone(), &mut mat_ctx)
                        .await?;
                    session = Some(own);
                }
            }
            plan.request = match &session {
                Some(own) => own.changed_by(&plan.target, plan.request, |r| insert(r, payloads))?,
                None => insert(plan.request, payloads)?,
            };
            let slot_gen = session.as_ref().map_or(0, |s| s.generation);
            let changed = !payloads.is_empty()
                && session.is_some_and(|s| s.is_changed_in(&plan.target, &plan.request));

            let mut all_derived = self.inner.default_derived.clone();
            all_derived.extend(std::mem::take(&mut plan.derived_fields));
            if !all_derived.is_empty() {
                plan.request = apply_derived_fields(plan.request, &all_derived, &mat_ctx)?;
            }

            *attempted = Some((plan.clone(), None));
            let url = plan.effective_url();
            self.inner
                .guardrail
                .check_url_and_safety(&url, plan.options.safety_class)?;

            let baseline_key = baseline_key(&plan);

            // Execute on wire!
            *attempted = Some((plan.clone(), Some(Instant::now())));
            let mut whole = plan.clone();
            Keep::whole(&self.inner.retention, &mut whole.options);
            let send_res = self.inner.engine.send(whole).await;

            match send_res {
                Err(err) => {
                    if !err.is_request_limit() {
                        self.unanswered(&err, &plan.options).await;
                    }
                    return Err(err);
                }
                Ok(mut rec) => {
                    // Check SessionSlot expiry + single-flight verification BEFORE recording.
                    if let (Some(slot_id), Some(resp)) = (&slot_opt, &rec.response) {
                        if self.inner.slots.has_slot(slot_id) {
                            match self
                                .inner
                                .slots
                                .observe_response(
                                    slot_id,
                                    slot_gen,
                                    &plan,
                                    changed,
                                    resp,
                                    &rec.metrics,
                                    &self.inner.engine,
                                )
                                .await?
                            {
                                SlotObserveOutcome::Ok => {}
                                SlotObserveOutcome::ExpiredRetry {
                                    reason,
                                    newly_paused,
                                    state_id,
                                } => {
                                    if newly_paused {
                                        self.inner
                                            .emit(EngineEvent::SlotAuthExpired {
                                                job_id: self.inner.job_id,
                                                slot_id: slot_id.clone(),
                                                state_id,
                                                reason,
                                                ts: Utc::now(),
                                            })
                                            .await;
                                    }
                                    if attempt < max_retries {
                                        attempt += 1;
                                        // Hold & retry once the slot is refreshed and resumed! If the job is stopped
                                        // instead, the checkpoint ends this without a record: the answer only says
                                        // that the session had ended, and clients send such a request again.
                                        self.wait_for_slot(slot_id).await;
                                        continue;
                                    }
                                }
                            }
                        }
                    }

                    // Populate job metadata & sequence.
                    rec.job_id = Some(self.inner.job_id);
                    rec.sequence = self.inner.sequence.fetch_add(1, Ordering::Relaxed);
                    rec.applied_payloads = applied(payloads);

                    let decision = self.judge(&mut rec, &plan, &baseline_key, false).await;
                    self.apply_health_decision(decision).await;

                    return Ok(rec);
                }
            }
        }
    }

    /// Evaluates the triggers of the job, and tells its safety and pacing controls about the answer. Every exchange with
    /// a response comes through here once, whatever the workload. The caller applies the decision.
    async fn judge(&self, rec: &mut ExchangeRecord, plan: &RequestPlan, baseline_key: &str, held_back: bool) -> HealthDecision {
        let Some(response) = rec.response.take() else {
            return HealthDecision::Continue;
        };
        let resp = &response;
        let expected_delay = plan.options.expected_delay;
        // A gate holds its requests back on purpose, so how long they take says nothing about the server.
        let exclude_from_drift = plan.options.exclude_from_drift || held_back;
        let empty_vars = BTreeMap::new();
        let eval_ctx = EvalContext {
            response: Some(resp),
            metrics: &rec.metrics,
            vars: &empty_vars,
        };
        for rule in &self.inner.triggers {
            if evaluate_all_criteria(&rule.criteria, &eval_ctx).unwrap_or(false) {
                self.inner.trigger_hits.fetch_add(1, Ordering::Relaxed);
                rec.trigger_hits.push(TriggerHit {
                    rule_id: rule.id.clone(),
                    action: format!("{:?}", rule.action),
                    detail: None,
                });
                self.inner
                    .emit(EngineEvent::TriggerMatched {
                        job_id: self.inner.job_id,
                        exchange_id: rec.exchange_id,
                        rule_id: rule.id.clone(),
                        action: rule.action,
                        ts: Utc::now(),
                    })
                    .await;
                match rule.action {
                    TriggerAction::TagOnly | TriggerAction::PinEvidence => {}
                    TriggerAction::Throttle => {
                        let _ = self
                            .inner
                            .rate_limiter
                            .throttle(
                                self.inner.safety_policy.throttle_backoff_factor,
                                self.inner.safety_policy.min_rps_floor,
                            )
                            .await;
                    }
                    TriggerAction::Pause => {
                        self.inner
                            .set_state(
                                JobState::Paused,
                                Some(PauseReason::safety(
                                    &rule.id,
                                    "inline trigger rule paused job",
                                )),
                            )
                            .await;
                    }
                    TriggerAction::Abort => {
                        if !self.inner.aborted.swap(true, Ordering::SeqCst) {
                            self.inner
                                .wind_down(PauseReason::safety(&rule.id, "inline trigger rule aborted job"))
                                .await;
                        }
                    }
                }
            }
        }

        // Update Safe-Scan Health Monitor.
        let decision = self.inner.health.lock().await.record_response(
            baseline_key,
            resp,
            &rec.metrics,
            expected_delay,
            exclude_from_drift,
        );

        // Update optional closed-loop AutoTuneController.
        let retry_after = resp
            .headers
            .iter()
            .find(|h| h.name_eq_ignore_ascii_case(b"retry-after"))
            .and_then(|h| h.value_str_lossy().trim().parse::<u64>().ok())
            .map(Duration::from_secs);
        self.observe_auto_tune(
            rec.metrics.timings.ttfb,
            resp.status_code,
            false,
            retry_after,
            exclude_from_drift || expected_delay.is_some(),
        )
        .await;
        rec.response = Some(response);
        decision
    }

    /// Tells the safety and pacing controls that a request got no answer.
    pub(crate) async fn unanswered(&self, err: &EngineError, options: &RequestOptions) {
        if matches!(err, EngineError::ScopeBlocked { .. } | EngineError::SafetyClassExceeded { .. }) {
            return;
        }
        self.observe_auto_tune(None, None, true, None, options.exclude_from_drift).await;
        let decision = self.inner.health.lock().await.record_transport_error();
        self.apply_health_decision(decision).await;
    }

    /// Says why if the job was cancelled, or if a trigger ended it. A paused job still goes on.
    pub(crate) fn still_going(&self) -> Result<(), EngineError> {
        if self.inner.cancelled.load(Ordering::SeqCst) {
            return Err(EngineError::ConnectionClosed("job cancelled".into()));
        }
        if self.inner.aborted.load(Ordering::SeqCst) {
            return Err(EngineError::ConnectionClosed("job aborted by safety/trigger".into()));
        }
        Ok(())
    }

    /// Keeps what went wrong in a run of a flow.
    pub(crate) async fn note_run(&self, run_id: &str, payload_index: Option<u64>, ended: &FlowRun) {
        let error = ended.steps.as_ref().err().map(ToString::to_string);
        let teardown_error = ended.teardown.as_ref().err().map(ToString::to_string);
        if error.is_some() {
            self.inner.failed_runs.fetch_add(1, Ordering::Relaxed);
        }
        let mut failures = self.inner.run_failures.lock().await;
        if (error.is_some() || teardown_error.is_some()) && failures.len() < MOST_RUN_FAILURES {
            failures.push(RunFailure { run_id: run_id.into(), payload_index, error, teardown_error });
        }
    }

    /// A payload set of the job. Scripts read them one payload at a time, because a set can be longer than their memory.
    pub fn payload_set(&self, name: &str) -> Option<&PayloadList> {
        self.inner.payload_sets.get(name)
    }

    async fn observe_auto_tune(
        &self,
        ttfb: Option<Duration>,
        status_code: Option<u16>,
        is_transport_error: bool,
        retry_after: Option<Duration>,
        exclude_from_drift: bool,
    ) {
        let adjustment = {
            let mut guard = self.inner.auto_tune.lock().await;
            guard.as_mut().and_then(|at| {
                at.observe(
                    ttfb,
                    status_code,
                    is_transport_error,
                    retry_after,
                    exclude_from_drift,
                )
            })
        };
        if let Some(adj) = adjustment {
            self.inner.concurrency_gate.set_limit(adj.new_concurrency);
            if let Some(rps) = adj.effective_rps {
                self.inner.rate_limiter.set_effective_rps(Some(rps)).await;
            }
            self.inner
                .emit(EngineEvent::AutoTuneAdjusted {
                    job_id: self.inner.job_id,
                    old_concurrency: adj.old_concurrency,
                    new_concurrency: adj.new_concurrency,
                    effective_rps: adj.effective_rps,
                    observed_rps: adj.observed_rps,
                    p95_ttfb_ms: adj.p95_ttfb_ms,
                    reason: adj.reason,
                    ts: Utc::now(),
                })
                .await;
        }
    }

    /// Hands a record to the sink, reduced to what the job keeps.
    async fn store(&self, mut rec: ExchangeRecord, options: &RequestOptions) -> Result<(), EngineError> {
        Keep::new(&self.inner.retention, options).apply(&mut rec);
        self.inner.sink.on_exchange(Arc::new(rec)).await
    }

    /// The bodies an exchange should have when it is sent past `send`, on a pinned connection.
    pub(crate) fn want_whole(&self, options: &mut RequestOptions) {
        Keep::whole(&self.inner.retention, options);
    }

    /// Records an exchange that wasn't sent with `send`, and judges it like one that was.
    pub async fn record_external_exchange(&self, mut rec: ExchangeRecord, plan: &RequestPlan) -> Result<(), EngineError> {
        let decision = self.judge(&mut rec, plan, &baseline_key(plan), false).await;
        self.record(rec, &plan.options).await?;
        self.apply_health_decision(decision).await;
        Ok(())
    }

    /// Counts and stores an exchange. `options` are the ones that the request came with.
    async fn record(&self, mut rec: ExchangeRecord, options: &RequestOptions) -> Result<(), EngineError> {
        rec.job_id = Some(self.inner.job_id);
        rec.sequence = self.inner.sequence.fetch_add(1, Ordering::Relaxed);
        let counter = match &rec.error {
            None => &self.inner.completed,
            Some(e) if e.is_blocked() => &self.inner.blocked,
            Some(_) => &self.inner.failed,
        };
        counter.fetch_add(1, Ordering::Relaxed);
        self.store(rec, options).await
    }

    async fn apply_health_decision(&self, decision: HealthDecision) {
        match decision {
            HealthDecision::Continue => {}
            HealthDecision::Cooldown {
                duration,
                rule,
                detail,
            } => {
                let eff_rps = self
                    .inner
                    .rate_limiter
                    .throttle(
                        self.inner.safety_policy.throttle_backoff_factor,
                        self.inner.safety_policy.min_rps_floor,
                    )
                    .await;
                let health = self.inner.health.lock().await.snapshot(eff_rps);
                self.inner
                    .emit(EngineEvent::SafetyAlert {
                        job_id: self.inner.job_id,
                        rule,
                        action_taken: "throttled".into(),
                        detail,
                        health,
                        ts: Utc::now(),
                    })
                    .await;
                // The whole job waits, and not only the task that got this answer.
                self.inner.rate_limiter.hold_for(duration).await;
                // The record of this answer is stored after the wait, and a cancelled job has nothing to wait for.
                tokio::select! {
                    () = tokio::time::sleep(duration) => {}
                    () = self.stopped() => {}
                }
            }
            HealthDecision::Throttle { rule, detail } => {
                let eff_rps = self
                    .inner
                    .rate_limiter
                    .throttle(
                        self.inner.safety_policy.throttle_backoff_factor,
                        self.inner.safety_policy.min_rps_floor,
                    )
                    .await;
                let health = self.inner.health.lock().await.snapshot(eff_rps);
                self.inner
                    .emit(EngineEvent::SafetyAlert {
                        job_id: self.inner.job_id,
                        rule,
                        action_taken: "throttled".into(),
                        detail,
                        health,
                        ts: Utc::now(),
                    })
                    .await;
            }
            HealthDecision::Pause { rule, detail } => {
                let eff_rps = self.inner.rate_limiter.effective_rps().await;
                let health = self.inner.health.lock().await.snapshot(eff_rps);
                self.inner
                    .emit(EngineEvent::SafetyAlert {
                        job_id: self.inner.job_id,
                        rule: rule.clone(),
                        action_taken: "paused".into(),
                        detail: detail.clone(),
                        health,
                        ts: Utc::now(),
                    })
                    .await;
                self.inner
                    .set_state(JobState::Paused, Some(PauseReason::safety(rule, detail)))
                    .await;
            }
        }
    }
}

/// Real-time control handle for a running or paused scan job.
pub struct JobHandle {
    inner: Arc<JobControlInner>,
    join: tokio::task::JoinHandle<Result<JobSummary, EngineError>>,
}

impl JobHandle {
    pub fn id(&self) -> JobId {
        self.inner.job_id
    }

    pub fn subscribe(&self) -> broadcast::Receiver<EngineEvent> {
        self.inner.events_tx.subscribe()
    }

    pub async fn status(&self) -> JobSnapshot {
        self.inner.snapshot().await
    }

    pub async fn pause(&self, reason: PauseReason) -> Result<(), EngineError> {
        self.inner.set_state(JobState::Paused, Some(reason)).await;
        Ok(())
    }

    pub async fn resume(&self) -> Result<(), EngineError> {
        // The health of a job that has ended stays as it was.
        if !self.inner.state.lock().await.0.has_ended() && !self.inner.winding_down() {
            self.inner.health.lock().await.reset_after_resume();
        }
        self.inner.set_state(JobState::Running, None).await;
        Ok(())
    }

    pub async fn update_rate(&self, rate: RatePolicy) -> Result<(), EngineError> {
        let new_conc = if let Some(at) = &rate.auto_tune {
            if at.enabled {
                let ctrl = AutoTuneController::new(at.clone());
                let c = ctrl.current_concurrency();
                *self.inner.auto_tune.lock().await = Some(ctrl);
                c
            } else {
                *self.inner.auto_tune.lock().await = None;
                rate.max_concurrency.max(1)
            }
        } else {
            *self.inner.auto_tune.lock().await = None;
            rate.max_concurrency.max(1)
        };
        self.inner.concurrency_gate.set_limit(new_conc);
        self.inner.rate_limiter.update_policy(rate).await;
        Ok(())
    }

    pub async fn update_session_slot(
        &self,
        slot_id: &str,
        update: SessionSlotUpdate,
        auto_resume_slot: bool,
    ) -> Result<(), EngineError> {
        self.inner
            .slots
            .update_slot(slot_id, update, auto_resume_slot)
            .await?;
        if auto_resume_slot {
            self.inner
                .emit(EngineEvent::SlotResumed {
                    job_id: self.inner.job_id,
                    slot_id: slot_id.to_string(),
                    ts: Utc::now(),
                })
                .await;
        }
        Ok(())
    }

    /// What a slot holds now. Works after the job has ended, too.
    pub async fn session_slot(&self, slot_id: &str) -> Result<SessionSlotState, EngineError> {
        self.inner.slots.state(slot_id).await.ok_or_else(|| {
            EngineError::InvalidTarget(format!("unknown session_slot '{slot_id}'"))
        })
    }

    /// Stops the job from sending more. Its state becomes `Cancelled` once the requests that were already sent have
    /// their answers and their records. Until then it is `Running`, with the cancel as the reason.
    pub async fn cancel(&self) -> Result<(), EngineError> {
        if self.inner.state.lock().await.0.has_ended() || self.inner.cancelled.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        self.inner.slots.unblock_all_for_cancel().await;
        self.inner.wind_down(PauseReason::operator("cancelled by caller")).await;
        Ok(())
    }

    /// Whether the job has ended and nothing more of it is sent or stored.
    pub fn is_done(&self) -> bool {
        *self.inner.done.borrow()
    }

    /// Waits for the end of the job without taking the handle, and gives its last snapshot.
    pub async fn ended(&self) -> JobSnapshot {
        // Fails only if the sender is gone, and `self` holds it.
        let _ = self.inner.done.subscribe().wait_for(|done| *done).await;
        self.status().await
    }

    pub async fn wait(self) -> Result<JobSummary, EngineError> {
        self.join
            .await
            .map_err(|e| EngineError::Batch(format!("job task panicked: {e}")))?
    }
}

/// Validate all criteria in a `ScanJobSpec` upfront (fail-fast).
fn validate_job_spec(spec: &ScanJobSpec) -> Result<(), EngineError> {
    for trig in &spec.triggers {
        for c in &trig.criteria {
            validate_criterion(c)?;
        }
    }
    for slot in &spec.session_slots {
        check_origins(&slot.placements)?;
        for c in &slot.suspect_expired {
            validate_criterion(c)?;
        }
        if let Some(v) = &slot.verify_session {
            for c in &v.valid_criteria {
                validate_criterion(c)?;
            }
        }
    }
    if let WorkloadSpec::Flow(flow) = &spec.workload {
        for step in flow.steps.iter().chain(flow.teardown.iter()) {
            for tr in &step.transitions {
                for c in &tr.when {
                    validate_criterion(c)?;
                }
            }
        }
    }
    Ok(())
}

/// Builds the requests of a job without sending them, so that a client can check them first.
pub(crate) async fn expand_job(spec: &ScanJobSpec, payload_store: &PayloadStore, limit: u64) -> Result<ExpandedJob, EngineError> {
    validate_job_spec(spec)?;
    let payloads = resolve_payload_sets(&spec.payload_sets, payload_store).await?;
    let expansion = Expansion::new(Arc::new(spec.clone()), payloads, limit).await?.ok_or_else(|| {
        EngineError::InvalidTarget("only requests and templates are known before the job runs".into())
    })?;
    expansion.written_out()
}

/// What every job is made of, whichever workload it has.
fn set_up(
    engine: &DefaultHttpEngine,
    rate_budgets: RateBudgetManager,
    config: ProgramJobConfig,
    payload_sets: PayloadSets,
    expansion: Option<&mut Expansion>,
    sink: Arc<dyn ExchangeSink>,
) -> Result<Arc<JobControlInner>, EngineError> {
    for c in config.triggers.iter().flat_map(|t| &t.criteria) {
        validate_criterion(c)?;
    }
    let guardrail = ScopeGuardrail::new(
        &config.safety.scope_allowlist,
        &config.safety.scope_excludes,
        config.safety.max_safety_class,
    )?;
    let budget = Arc::new(RequestBudget::new(config.execution.max_requests));
    let guardrail = guardrail.with_budget(budget.clone());
    // Also holds for what a job sends without asking here first, such as redirects and session checks.
    let engine = engine.within(guardrail.clone()).with_defaults(&config.execution);
    let (events_tx, _) = broadcast::channel(512);
    let auto_tune_ctrl = config
        .rate
        .auto_tune
        .as_ref()
        .filter(|a| a.enabled)
        .cloned()
        .map(AutoTuneController::new);
    let init_conc = auto_tune_ctrl
        .as_ref()
        .map(|a| a.current_concurrency())
        .unwrap_or_else(|| config.rate.max_concurrency.max(1));
    let (total, skipped_targets) = match expansion {
        Some(e) => (Some(e.total), std::mem::take(&mut e.skipped_targets)),
        None => (None, Vec::new()),
    };

    Ok(Arc::new(JobControlInner {
        job_id: config.job_id.unwrap_or_default(),
        name: config.name,
        engine,
        sink,
        events_tx,
        rate_limiter: JobRateLimiter::new(config.rate),
        concurrency_gate: DynamicConcurrencyGate::new(init_conc),
        auto_tune: Mutex::new(auto_tune_ctrl),
        rate_budgets,
        slots: SessionSlotManager::new(config.session_slots),
        health: Mutex::new(HealthMonitor::new(config.safety.clone())),
        guardrail,
        budget,
        triggers: config.triggers,
        payload_sets,
        default_derived: config.execution.default_derived_fields,
        safety_policy: config.safety,
        retention: config.retention,
        state: Mutex::new((JobState::Running, None)),
        pause_notify: Notify::new(),
        cancelled: AtomicBool::new(false),
        aborted: AtomicBool::new(false),
        completed: AtomicU64::new(0),
        total,
        failed: AtomicU64::new(0),
        blocked: AtomicU64::new(0),
        skipped_targets,
        failed_runs: AtomicU64::new(0),
        run_failures: Mutex::new(Vec::new()),
        error: Mutex::new(None),
        trigger_hits: AtomicU64::new(0),
        sequence: AtomicU64::new(0),
        done: watch::Sender::new(false),
        job_vars: Mutex::new(BTreeMap::new()),
        named_gates: Mutex::new(HashMap::new()),
    }))
}

/// Spawn a declarative `ScanJobSpec` asynchronously and return its `JobHandle`.
pub async fn spawn_scan_job(
    engine: DefaultHttpEngine,
    rate_budgets: RateBudgetManager,
    payload_store: PayloadStore,
    spec: ScanJobSpec,
    sink: Arc<dyn ExchangeSink>,
) -> Result<JobHandle, EngineError> {
    validate_job_spec(&spec)?;
    let payload_sets = resolve_payload_sets(&spec.payload_sets, &payload_store).await?;
    if let WorkloadSpec::Flow(FlowSpec { iterate_payloads: Some(i), .. }) = &spec.workload {
        if !payload_sets.contains_key(&i.payload_set_ref) {
            return Err(EngineError::InvalidTarget(format!("flow payload_set_ref '{}' not found", i.payload_set_ref)));
        }
    }

    // Checked before the job starts, so that a template which can't be filled is refused here.
    let spec = Arc::new(spec);
    let mut expansion = Expansion::new(spec.clone(), payload_sets.clone(), engine.max_job_requests()).await?;
    let config = ProgramJobConfig {
        job_id: spec.job_id,
        name: spec.name.clone(),
        rate: spec.rate.clone(),
        safety: spec.safety.clone(),
        session_slots: spec.session_slots.clone(),
        execution: spec.execution.clone(),
        retention: spec.retention.clone(),
        triggers: spec.triggers.clone(),
        payload_sets: BTreeMap::new(),
    };
    let inner = set_up(&engine, rate_budgets, config, payload_sets.clone(), expansion.as_mut(), sink)?;

    let ctx = ScanContext {
        inner: inner.clone(),
    };
    let inner_task = inner.clone();

    let join = tokio::spawn(async move {
        let start = Instant::now();
        inner_task.set_state(JobState::Running, None).await;

        let work = async move {
            match &spec.workload {
                WorkloadSpec::Requests { .. }
                | WorkloadSpec::Templated { .. }
                | WorkloadSpec::MultiTemplated { .. } => {
                    let expansion = expansion.expect("these requests are known");
                    run_concurrent_plans(&ctx, expansion.requests()).await
                }
                WorkloadSpec::Batched {
                    strategy,
                    rounds,
                    round_delay,
                    setup,
                    items,
                    teardown,
                } => {
                    for r in 0..(*rounds).max(1) {
                        ctx.checkpoint().await?;
                        if r > 0 && !round_delay.is_zero() {
                            tokio::time::sleep(*round_delay).await;
                        }
                        let steps = |steps: &'static str| format!("round-{r}-{steps}");
                        let run_steps = |list: &[engine_core::FlowStep], name: String| {
                            let (ctx, list) = (ctx.clone(), list.to_vec());
                            async move {
                                execute_flow_steps(
                                    &ctx,
                                    &list,
                                    &[],
                                    engine_core::CookieJarMode::UseSessionSlot,
                                    list.len().max(8),
                                    &name,
                                    &BTreeMap::new(),
                                    &BTreeMap::new(),
                                    false,
                                )
                                .await
                                .steps
                                .map(|_| ())
                            }
                        };
                        let round = async {
                            if !setup.is_empty() {
                                run_steps(setup, steps("setup")).await?;
                            }
                            let mut prepared_items = Vec::with_capacity(items.len());
                            for item in items {
                                prepared_items.push(ctx.prepare_plan_for_gate(item.clone(), &BTreeMap::new()).await?);
                            }
                            ctx.release_plans(strategy.clone(), prepared_items).await.map(|_| ())
                        }
                        .await;
                        // The teardown undoes what the setup did, so it also runs after a round that failed. A job
                        // that was stopped sends nothing more, and so not this either.
                        let torn_down = match teardown.is_empty() || ctx.still_going().is_err() {
                            true => Ok(()),
                            false => run_steps(teardown, steps("teardown")).await,
                        };
                        round.and(torn_down)?;
                    }
                    Ok(())
                }
                WorkloadSpec::Flow(flow_spec) => {
                    execute_flow_spec(&ctx, flow_spec, &payload_sets).await
                }
                WorkloadSpec::Script(_) => Err(EngineError::UnsupportedProtocol(
                    "WorkloadSpec::Script must be compiled with `engine-script` (LuauRuntime) and run via `start_program`".into(),
                )),
            }
        };
        inner_task.finish(catch_panic(work).await, start).await
    });

    Ok(JobHandle { inner, join })
}

/// Configuration bundle for launching a native Rust `ScanProgram` (or compiled Luau script)
/// inside a managed `ScanContext`, preserving explicit `job_id` attribution across sinks & WS.
#[derive(Clone, Debug)]
pub struct ProgramJobConfig {
    pub job_id: Option<JobId>,
    pub name: String,
    pub rate: RatePolicy,
    pub safety: SafetyPolicy,
    pub session_slots: Vec<engine_core::SessionSlotSpec>,
    pub execution: ExecutionPolicy,
    pub retention: RetentionPolicy,
    pub triggers: Vec<TriggerRule>,
    /// A script reads them with `ctx:payload(name, index)`.
    pub payload_sets: BTreeMap<String, PayloadSource>,
}

impl ProgramJobConfig {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            job_id: None,
            name: name.into(),
            rate: RatePolicy::default(),
            safety: SafetyPolicy::safe_default(),
            session_slots: Vec::new(),
            execution: ExecutionPolicy::default(),
            retention: RetentionPolicy::default(),
            triggers: Vec::new(),
            payload_sets: BTreeMap::new(),
        }
    }

    pub fn with_job_id(mut self, job_id: JobId) -> Self {
        self.job_id = Some(job_id);
        self
    }

    pub fn with_rate(mut self, rate: RatePolicy) -> Self {
        self.rate = rate;
        self
    }

    pub fn with_safety(mut self, safety: SafetyPolicy) -> Self {
        self.safety = safety;
        self
    }

    pub fn with_session_slots(mut self, slots: Vec<engine_core::SessionSlotSpec>) -> Self {
        self.session_slots = slots;
        self
    }

    pub fn with_execution(mut self, execution: ExecutionPolicy) -> Self {
        self.execution = execution;
        self
    }

    pub fn with_retention(mut self, retention: RetentionPolicy) -> Self {
        self.retention = retention;
        self
    }

    pub fn with_triggers(mut self, triggers: Vec<TriggerRule>) -> Self {
        self.triggers = triggers;
        self
    }

    pub fn with_payload_sets(mut self, payload_sets: BTreeMap<String, PayloadSource>) -> Self {
        self.payload_sets = payload_sets;
        self
    }
}

/// Spawn a native Rust `ScanProgram` inside a managed `ScanContext`.
pub async fn spawn_scan_program(
    engine: DefaultHttpEngine,
    rate_budgets: RateBudgetManager,
    payload_store: PayloadStore,
    config: ProgramJobConfig,
    program: Arc<dyn ScanProgram>,
    sink: Arc<dyn ExchangeSink>,
) -> Result<JobHandle, EngineError> {
    for c in config.session_slots.iter().flat_map(|s| s.suspect_expired.iter().chain(s.verify_session.iter().flat_map(|v| &v.valid_criteria))) {
        validate_criterion(c)?;
    }
    let payload_sets = resolve_payload_sets(&config.payload_sets, &payload_store).await?;
    let inner = set_up(&engine, rate_budgets, config, payload_sets, None, sink)?;

    let ctx = ScanContext {
        inner: inner.clone(),
    };
    let inner_task = inner.clone();

    let join = tokio::spawn(async move {
        let start = Instant::now();
        inner_task.set_state(JobState::Running, None).await;
        let result = catch_panic(async move { program.run(ctx).await }).await;
        inner_task.finish(result, start).await
    });

    Ok(JobHandle { inner, join })
}

async fn run_concurrent_plans(
    ctx: &ScanContext,
    plans: impl Iterator<Item = (RequestPlan, Payloads)> + Send,
) -> Result<(), EngineError> {
    let mut join_set = JoinSet::new();
    let mut stopped = Ok(());

    for (plan, applied) in plans {
        // Continuously drain completed tasks so memory stays O(max_concurrency).
        while join_set.try_join_next().is_some() {}

        // The requests that are already sent still get their answers and their records. Leaving here at once would
        // drop them with the set, although the server has seen them.
        if let Err(e) = ctx.checkpoint().await {
            stopped = Err(e);
            break;
        }
        let permit = ctx.inner.concurrency_gate.acquire().await;
        let ctx_c = ctx.clone();
        join_set.spawn(async move {
            let _permit = permit;
            let _ = ctx_c
                .send_with_payloads(plan, applied, &BTreeMap::new())
                .await;
        });
    }

    while join_set.join_next().await.is_some() {}
    stopped
}
