//! Managed Scan Job Runner, `JobHandle`, `ScanContext`, and `ScanProgram` trait.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use engine_core::{
    apply_derived_fields, evaluate_all_criteria, validate_criterion, AppliedPayload, BatchResult,
    CombinatorMode, ConnectOptions, EngineError, EngineEvent, EvalContext, ExchangeId,
    ExchangeRecord, ExecutionPolicy, InsertionPoint, JobId, JobSnapshot, JobState, JobSummary, MaterializeContext, PauseReason,
    PayloadSource, RatePolicy, RequestOptions, RequestPlan, RetentionPolicy, SafetyPolicy,
    ScanJobSpec, ScopeGuardrail, SessionSlotSpec, SessionSlotState, SessionSlotUpdate,
    SkippedTarget, SyncStrategy, Target, TemplateTarget, TriggerAction,
    TriggerHit, TriggerRule, WireRequest, WorkloadSpec,
};
use sha2::{Digest, Sha256};
use serde::Serialize;
use tokio::sync::{broadcast, Mutex, Notify};
use tokio::task::JoinSet;

use crate::batch::{failed_exchange, RequestBatch};
use crate::engine::DefaultHttpEngine;
use crate::flow::{execute_flow_spec, execute_flow_steps};
use crate::pinned::PinnedConnection;
use crate::rate::{
    AutoTuneController, DynamicConcurrencyGate, JobRateLimiter, PayloadStore, RateBudgetManager,
};
use crate::retention::Keep;
use crate::safety::{HealthDecision, HealthMonitor};
use crate::session::{check_origins, dress, dress_and_change, SessionSlotManager, SlotObserveOutcome};
use crate::sinks::ExchangeSink;
use crate::HttpEngine;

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
    triggers: Vec<TriggerRule>,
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
    error: Mutex<Option<String>>,
    trigger_hits: AtomicU64,
    sequence: AtomicU64,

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
            if state.0.has_ended() {
                return false;
            }
            *state = (new_state, reason.clone());
        }
        self.announce(new_state, reason).await;
        true
    }

    /// Sets the final state, also over a `Cancelled` or `Aborted` that was set while the job was still winding down.
    async fn set_final_state(&self, new_state: JobState, reason: Option<PauseReason>) {
        *self.state.lock().await = (new_state, reason.clone());
        self.announce(new_state, reason).await;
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
            skipped_targets: self.skipped_targets.clone(),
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
        let _ = self.sink.flush().await;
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
            return Err(e);
        }
        self.set_final_state(final_state, None).await;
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
            if self.inner.cancelled.load(Ordering::SeqCst) {
                return Err(EngineError::ConnectionClosed("job cancelled".into()));
            }
            if self.inner.aborted.load(Ordering::SeqCst) {
                return Err(EngineError::ConnectionClosed("job aborted by safety/trigger".into()));
            }
            let notified = self.inner.pause_notify.notified();
            let is_paused = self.inner.state.lock().await.0 == JobState::Paused;
            if !is_paused {
                return Ok(());
            }
            notified.await;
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
                self.inner.slots.wait_until_active(&sid).await;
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
                for (ex, plan) in result.exchanges.iter().zip(&plans) {
                    self.record_external_exchange(ex.clone(), &plan.options).await?;
                }
                Ok(result)
            }
            Err(err) => {
                let took = started.elapsed();
                for plan in &plans {
                    self.record_failure(plan, Vec::new(), &err, took).await?;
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
        self.record_external_exchange(rec, &plan.options).await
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
            self.inner
                .rate_budgets
                .acquire(&base_plan.target.host, slot_opt.as_deref())
                .await;
            self.inner.rate_limiter.acquire_pace().await;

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

            let baseline_key = plan
                .options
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
                });
            let expected_delay = plan.options.expected_delay;
            let exclude_from_drift = plan.options.exclude_from_drift;

            // Execute on wire!
            *attempted = Some((plan.clone(), Some(Instant::now())));
            let mut whole = plan.clone();
            Keep::whole(&self.inner.retention, &mut whole.options);
            let send_res = self.inner.engine.send(whole).await;

            match send_res {
                Err(err) => {
                    self.observe_auto_tune(None, None, true, None, exclude_from_drift)
                        .await;
                    let decision = self.inner.health.lock().await.record_transport_error();
                    self.apply_health_decision(decision).await;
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
                                        // Hold & retry once the slot is refreshed and resumed!
                                        self.inner.slots.wait_until_active(slot_id).await;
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

                    // Evaluate inline TriggerRules (unified WASMS Criteria).
                    if let Some(resp) = &rec.response {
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
                                        self.inner.aborted.store(true, Ordering::SeqCst);
                                        self.inner
                                            .set_state(
                                                JobState::Aborted,
                                                Some(PauseReason::safety(
                                                    &rule.id,
                                                    "inline trigger rule aborted job",
                                                )),
                                            )
                                            .await;
                                    }
                                }
                            }
                        }

                        // Update Safe-Scan Health Monitor.
                        let decision = self.inner.health.lock().await.record_response(
                            &baseline_key,
                            resp,
                            &rec.metrics,
                            expected_delay,
                            exclude_from_drift,
                        );
                        self.apply_health_decision(decision).await;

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
                    }

                    return Ok(rec);
                }
            }
        }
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

    /// `options` are the ones that the request came with.
    pub async fn record_external_exchange(
        &self,
        mut rec: ExchangeRecord,
        options: &RequestOptions,
    ) -> Result<(), EngineError> {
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
                tokio::time::sleep(duration).await;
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
        if !self.inner.state.lock().await.0.has_ended() {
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

    pub async fn cancel(&self) -> Result<(), EngineError> {
        self.inner.cancelled.store(true, Ordering::SeqCst);
        self.inner.slots.unblock_all_for_cancel().await;
        self.inner
            .set_state(
                JobState::Cancelled,
                Some(PauseReason::operator("cancelled by caller")),
            )
            .await;
        Ok(())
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

async fn resolve_payload_sets(
    spec: &ScanJobSpec,
    store: &PayloadStore,
) -> Result<BTreeMap<String, Vec<String>>, EngineError> {
    let mut out = BTreeMap::new();
    for (name, src) in &spec.payload_sets {
        let items = match src {
            PayloadSource::Inline { items, .. } => items.clone(),
            PayloadSource::ContentAddressed { sha256 } => {
                let arc = store.get(sha256).await.ok_or_else(|| {
                    EngineError::InvalidTarget(format!(
                        "content-addressed payload set '{sha256}' not found in PayloadStore"
                    ))
                })?;
                (*arc).clone()
            }
            PayloadSource::IntRange { start, end, step } => {
                let s = (*step).max(1);
                let mut v = Vec::new();
                let mut cur = *start;
                while cur <= *end {
                    v.push(cur.to_string());
                    cur = cur.saturating_add(s);
                }
                v
            }
        };
        out.insert(name.clone(), items);
    }
    Ok(out)
}

/// The requests of a job as they are sent, except for derived fields and for what changes in the
/// session slots while the job runs.
#[derive(Clone, Debug, Serialize)]
pub struct ExpandedJob {
    /// In the order in which the job sends them. `attribution.payload_index` has the payload.
    pub requests: Vec<RequestPlan>,
    pub skipped_targets: Vec<SkippedTarget>,
}

/// Builds the requests of a job without sending them, so that a client can check them first.
pub(crate) async fn expand_job(spec: &ScanJobSpec, payload_store: &PayloadStore) -> Result<ExpandedJob, EngineError> {
    validate_job_spec(spec)?;
    let payloads = resolve_payload_sets(spec, payload_store).await?;
    let (plans, skipped_targets) = expand_workload(spec, &payloads)?;
    let plans = plans.ok_or_else(|| {
        EngineError::InvalidTarget("only requests and templates are known before the job runs".into())
    })?;
    let requests = plans
        .into_iter()
        .map(|(mut plan, payloads)| {
            plan.request = with_payloads(&plan, &payloads, slot_of(&plan, &spec.session_slots))?;
            Ok(plan)
        })
        .collect::<Result<_, EngineError>>()?;
    Ok(ExpandedJob { requests, skipped_targets })
}

/// Payloads with their places. They go into a request after its session, which would replace them.
type Payloads = Vec<(Arc<InsertionPoint>, Bytes)>;
type BuiltPlans = Vec<(RequestPlan, Payloads)>;

fn applied(payloads: &Payloads) -> Vec<AppliedPayload> {
    let one = |(point, payload): &(Arc<InsertionPoint>, Bytes)| AppliedPayload {
        insertion_point_id: point.id.clone(),
        payload: payload.clone(),
    };
    payloads.iter().map(one).collect()
}

fn insert(mut request: WireRequest, payloads: &Payloads) -> Result<WireRequest, EngineError> {
    for (point, payload) in payloads {
        request = request.apply_insertions(&[(point, payload)])?;
    }
    Ok(request)
}

fn slot_of<'a>(plan: &RequestPlan, slots: &'a [SessionSlotSpec]) -> Option<&'a SessionSlotSpec> {
    let id = plan.options.session_slot.as_ref()?;
    slots.iter().find(|s| s.slot_id == *id)
}

/// The request as it is sent while the slot has its first values.
fn with_payloads(
    plan: &RequestPlan,
    payloads: &Payloads,
    slot: Option<&SessionSlotSpec>,
) -> Result<WireRequest, EngineError> {
    let Some(slot) = slot else {
        return insert(plan.request.clone(), payloads);
    };
    let own = |r| dress(&slot.placements, &slot.cookies, &plan.target, r);
    let request = dress_and_change(&slot.placements, &slot.cookies, &plan.target, plan.request.clone(), |r| insert(r, payloads))?;
    if !slot.suspect_expired.is_empty() && slot.verify_session.is_none() && !payloads.is_empty() && own(request.clone())? != request {
        return Err(EngineError::Insertion(format!(
            "the payload changes a value of the session slot '{}', which needs verify_session to tell a refused payload from an expired session",
            slot.slot_id
        )));
    }
    Ok(request)
}

/// `None` for a workload whose requests depend on responses.
fn expand_workload(
    spec: &ScanJobSpec,
    resolved_payloads: &BTreeMap<String, Vec<String>>,
) -> Result<(Option<BuiltPlans>, Vec<SkippedTarget>), EngineError> {
    let mut skipped_targets = Vec::new();
    let plans = match &spec.workload {
        WorkloadSpec::Requests { items } => {
            Some(items.iter().cloned().map(|p| (p, Vec::new())).collect())
        }
        WorkloadSpec::Templated {
            base,
            insertion_points,
            payload_set_refs,
            attack_mode,
            baseline,
        } => {
            let target = TemplateTarget {
                base: base.clone(),
                insertion_points: insertion_points.clone(),
                payload_set_refs: payload_set_refs.clone(),
                attack_mode: *attack_mode,
            };
            Some(expand_target(&target, resolved_payloads, baseline.as_ref(), slot_of(&target.base, &spec.session_slots))?)
        }
        WorkloadSpec::MultiTemplated { targets, baseline } => {
            let mut plans = Vec::new();
            for (index, target) in targets.iter().enumerate() {
                match expand_target(target, resolved_payloads, baseline.as_ref(), slot_of(&target.base, &spec.session_slots)) {
                    Ok(more) => plans.extend(more),
                    Err(e) => skipped_targets.push(SkippedTarget {
                        index,
                        interaction_id: target.base.attribution.interaction_id.clone(),
                        error: e.to_string(),
                    }),
                }
            }
            let none_left = skipped_targets.len() == targets.len();
            if !skipped_targets.is_empty() && (none_left || !spec.execution.skip_invalid_targets) {
                let list: Vec<String> = skipped_targets
                    .iter()
                    .map(|t| match &t.interaction_id {
                        Some(id) => format!("target {} ({id}): {}", t.index, t.error),
                        None => format!("target {}: {}", t.index, t.error),
                    })
                    .collect();
                return Err(EngineError::Insertion(format!(
                    "{} of {} targets can't be built: {}",
                    list.len(),
                    targets.len(),
                    list.join("; ")
                )));
            }
            Some(plans)
        }
        _ => None,
    };
    Ok((plans, skipped_targets))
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
    let resolved_payloads = resolve_payload_sets(&spec, &payload_store).await?;

    let guardrail = ScopeGuardrail::new(
        &spec.safety.scope_allowlist,
        &spec.safety.scope_excludes,
        spec.safety.max_safety_class,
    )?;
    // Also holds for what a job sends without asking here first, such as redirects and session checks.
    let engine = engine.within(guardrail.clone()).with_defaults(&spec.execution);

    // Built before the job starts, so that a template which can't be filled is refused here.
    let (mut plans, skipped_targets) = expand_workload(&spec, &resolved_payloads)?;

    let job_id = spec.job_id.unwrap_or_default();
    let (events_tx, _) = broadcast::channel(512);

    let auto_tune_ctrl = spec
        .rate
        .auto_tune
        .as_ref()
        .filter(|a| a.enabled)
        .cloned()
        .map(AutoTuneController::new);
    let init_conc = auto_tune_ctrl
        .as_ref()
        .map(|a| a.current_concurrency())
        .unwrap_or_else(|| spec.rate.max_concurrency.max(1));

    let inner = Arc::new(JobControlInner {
        job_id,
        name: spec.name.clone(),
        engine,
        sink: sink.clone(),
        events_tx,
        rate_limiter: JobRateLimiter::new(spec.rate.clone()),
        concurrency_gate: DynamicConcurrencyGate::new(init_conc),
        auto_tune: Mutex::new(auto_tune_ctrl),
        rate_budgets,
        slots: SessionSlotManager::new(spec.session_slots.clone()),
        health: Mutex::new(HealthMonitor::new(spec.safety.clone())),
        guardrail,
        triggers: spec.triggers.clone(),
        default_derived: spec.execution.default_derived_fields.clone(),
        safety_policy: spec.safety.clone(),
        retention: spec.retention.clone(),
        state: Mutex::new((JobState::Running, None)),
        pause_notify: Notify::new(),
        cancelled: AtomicBool::new(false),
        aborted: AtomicBool::new(false),
        completed: AtomicU64::new(0),
        total: plans.as_ref().map(|p: &Vec<_>| p.len() as u64),
        failed: AtomicU64::new(0),
        blocked: AtomicU64::new(0),
        skipped_targets,
        error: Mutex::new(None),
        trigger_hits: AtomicU64::new(0),
        sequence: AtomicU64::new(0),
        job_vars: Mutex::new(BTreeMap::new()),
        named_gates: Mutex::new(HashMap::new()),
    });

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
                    run_concurrent_plans(&ctx, plans.take().unwrap_or_default()).await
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
                        if !setup.is_empty() {
                            let _ = execute_flow_steps(
                                &ctx,
                                setup,
                                &[],
                                engine_core::CookieJarMode::UseSessionSlot,
                                setup.len().max(8),
                                &format!("round-{r}-setup"),
                                &BTreeMap::new(),
                                &BTreeMap::new(),
                                false,
                            )
                            .await?;
                        }
                        let mut prepared_items = Vec::with_capacity(items.len());
                        for item in items {
                            let prepared = ctx
                                .prepare_plan_for_gate(item.clone(), &BTreeMap::new())
                                .await?;
                            prepared_items.push(prepared);
                        }
                        ctx.release_plans(strategy.clone(), prepared_items).await?;
                        if !teardown.is_empty() {
                            let _ = execute_flow_steps(
                                &ctx,
                                teardown,
                                &[],
                                engine_core::CookieJarMode::UseSessionSlot,
                                teardown.len().max(8),
                                &format!("round-{r}-teardown"),
                                &BTreeMap::new(),
                                &BTreeMap::new(),
                                false,
                            )
                            .await?;
                        }
                    }
                    Ok(())
                }
                WorkloadSpec::Flow(flow_spec) => {
                    execute_flow_spec(&ctx, flow_spec, &resolved_payloads).await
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
}

/// Spawn a native Rust `ScanProgram` inside a managed `ScanContext`.
pub async fn spawn_scan_program(
    engine: DefaultHttpEngine,
    rate_budgets: RateBudgetManager,
    config: ProgramJobConfig,
    program: Arc<dyn ScanProgram>,
    sink: Arc<dyn ExchangeSink>,
) -> Result<JobHandle, EngineError> {
    let guardrail = ScopeGuardrail::new(
        &config.safety.scope_allowlist,
        &config.safety.scope_excludes,
        config.safety.max_safety_class,
    )?;
    let engine = engine.within(guardrail.clone()).with_defaults(&config.execution);
    let job_id = config.job_id.unwrap_or_default();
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

    let inner = Arc::new(JobControlInner {
        job_id,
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
        triggers: Vec::new(),
        default_derived: config.execution.default_derived_fields,
        safety_policy: config.safety,
        retention: config.retention,
        state: Mutex::new((JobState::Running, None)),
        pause_notify: Notify::new(),
        cancelled: AtomicBool::new(false),
        aborted: AtomicBool::new(false),
        completed: AtomicU64::new(0),
        total: None,
        failed: AtomicU64::new(0),
        blocked: AtomicU64::new(0),
        skipped_targets: Vec::new(),
        error: Mutex::new(None),
        trigger_hits: AtomicU64::new(0),
        sequence: AtomicU64::new(0),
        job_vars: Mutex::new(BTreeMap::new()),
        named_gates: Mutex::new(HashMap::new()),
    });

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
    plans: BuiltPlans,
) -> Result<(), EngineError> {
    let mut join_set = JoinSet::new();

    for (plan, applied) in plans {
        // Continuously drain completed tasks so memory stays O(max_concurrency).
        while join_set.try_join_next().is_some() {}

        ctx.checkpoint().await?;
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
    Ok(())
}

/// Expand a `TemplateTarget` with `CombinatorMode` and optional `BaselinePolicy`.
fn expand_target(
    t: &TemplateTarget,
    payload_sets: &BTreeMap<String, Vec<String>>,
    baseline: Option<&engine_core::BaselinePolicy>,
    slot: Option<&SessionSlotSpec>,
) -> Result<BuiltPlans, EngineError> {
    let points: Vec<_> = t.insertion_points.iter().cloned().map(Arc::new).collect();
    let mut out = Vec::new();

    if let Some(bp) = baseline {
        for _ in 0..bp.initial_samples {
            let mut base_plan = t.base.clone();
            base_plan.attribution.is_baseline = true;
            out.push((base_plan, Vec::new()));
        }
    }

    let sets: Vec<(&str, &Vec<String>)> = t
        .payload_set_refs
        .iter()
        .map(|r| {
            payload_sets
                .get(r)
                .map(|v| (r.as_str(), v))
                .ok_or_else(|| {
                    EngineError::InvalidTarget(format!("payload_set_ref '{r}' not found"))
                })
        })
        .collect::<Result<Vec<_>, _>>()?;

    let mut mutated_count = 0usize;
    let push_mutated =
        |out: &mut BuiltPlans,
         mutated_count: &mut usize,
         assignments: Vec<(usize, &str, usize, &String)>|
         -> Result<(), EngineError> {
            if let Some(bp) = baseline {
                if let Some(every_n) = bp.every_n_requests {
                    if every_n > 0 && *mutated_count > 0 && (*mutated_count).is_multiple_of(every_n) {
                        let mut base_plan = t.base.clone();
                        base_plan.attribution.is_baseline = true;
                        out.push((base_plan, Vec::new()));
                    }
                }
            }
            let mut plan = t.base.clone();
            let mut payloads = Vec::with_capacity(assignments.len());
            for (ip_idx, set_ref, p_idx, payload) in &assignments {
                let ip = &points[*ip_idx];
                if plan.attribution.parameter_name.is_none() {
                    plan.attribution.parameter_name =
                        ip.parameter_name.clone().or_else(|| Some(ip.id.clone()));
                }
                plan.attribution.payload_set_id = Some((*set_ref).to_string());
                plan.attribution.payload_index = Some(*p_idx as u64);
                plan.attribution.payload_hash = Some(format!(
                    "sha256:{}",
                    hex::encode(Sha256::digest(payload.as_bytes()))
                ));
                payloads.push((ip.clone(), Bytes::copy_from_slice(payload.as_bytes())));
            }
            // Inserted when the request's turn comes. Trying it now shows whether that will work.
            with_payloads(&plan, &payloads, slot)?;
            *mutated_count += 1;
            out.push((plan, payloads));
            Ok(())
        };

    match t.attack_mode {
        CombinatorMode::Sniper => {
            let Some((set_ref, list)) = sets.first() else {
                return Ok(out);
            };
            for ip_idx in 0..t.insertion_points.len() {
                for (p_idx, payload) in list.iter().enumerate() {
                    push_mutated(
                        &mut out,
                        &mut mutated_count,
                        vec![(ip_idx, *set_ref, p_idx, payload)],
                    )?;
                }
            }
        }
        CombinatorMode::BatteringRam => {
            let Some((set_ref, list)) = sets.first() else {
                return Ok(out);
            };
            for (p_idx, payload) in list.iter().enumerate() {
                let all: Vec<_> = (0..t.insertion_points.len())
                    .map(|ip_idx| (ip_idx, *set_ref, p_idx, payload))
                    .collect();
                push_mutated(&mut out, &mut mutated_count, all)?;
            }
        }
        CombinatorMode::Pitchfork => {
            let min_len = sets.iter().map(|(_, s)| s.len()).min().unwrap_or(0);
            let count = t.insertion_points.len().min(sets.len());
            for row in 0..min_len {
                let mut assigns = Vec::with_capacity(count);
                for (ip_idx, (set_ref, list)) in sets.iter().enumerate().take(count) {
                    assigns.push((ip_idx, *set_ref, row, &list[row]));
                }
                push_mutated(&mut out, &mut mutated_count, assigns)?;
            }
        }
        CombinatorMode::ClusterBomb => {
            let count = t.insertion_points.len().min(sets.len());
            if count == 0 {
                return Ok(out);
            }
            let mut indices = vec![0usize; count];
            if sets[..count].iter().any(|(_, s)| s.is_empty()) {
                return Ok(out);
            }
            loop {
                let assigns: Vec<_> = (0..count)
                    .map(|i| (i, sets[i].0, indices[i], &sets[i].1[indices[i]]))
                    .collect();
                push_mutated(&mut out, &mut mutated_count, assigns)?;

                let mut carry = true;
                for i in (0..count).rev() {
                    if carry {
                        indices[i] += 1;
                        if indices[i] >= sets[i].1.len() {
                            indices[i] = 0;
                        } else {
                            carry = false;
                        }
                    }
                }
                if carry {
                    break;
                }
            }
        }
    }

    Ok(out)
}
