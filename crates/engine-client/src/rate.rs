//! Engine-wide keyed `RateBudgetManager`, hot-updatable per-job `JobRateLimiter`,
//! dynamically resizable `DynamicConcurrencyGate`, closed-loop `AutoTuneController`,
//! and content-addressed `PayloadStore`.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use engine_core::{AutoTunePolicy, RateBudget, RateBudgetKey, RatePolicy};
use rand::Rng;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex, Notify};

struct SlidingWindowBucket {
    max_requests: u32,
    window: Duration,
    timestamps: VecDeque<Instant>,
}

impl SlidingWindowBucket {
    fn new(max_requests: u32, window: Duration) -> Self {
        Self {
            max_requests: max_requests.max(1),
            window,
            timestamps: VecDeque::with_capacity(max_requests as usize),
        }
    }

    fn try_reserve(&mut self, now: Instant) -> Option<Duration> {
        while let Some(&front) = self.timestamps.front() {
            if now.duration_since(front) >= self.window {
                self.timestamps.pop_front();
            } else {
                break;
            }
        }
        if (self.timestamps.len() as u32) < self.max_requests {
            self.timestamps.push_back(now);
            None
        } else {
            let oldest = *self.timestamps.front().unwrap();
            let wait = self.window.saturating_sub(now.duration_since(oldest));
            Some(wait.max(Duration::from_millis(1)))
        }
    }
}

/// Engine-wide keyed rate budgets shared across all concurrent jobs.
#[derive(Clone, Default)]
pub struct RateBudgetManager {
    buckets: Arc<Mutex<HashMap<RateBudgetKey, SlidingWindowBucket>>>,
}

impl RateBudgetManager {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn set_budgets(&self, budgets: Vec<RateBudget>) {
        let mut map = self.buckets.lock().await;
        map.clear();
        for b in budgets {
            map.insert(b.key, SlidingWindowBucket::new(b.max_requests, b.window));
        }
    }

    pub async fn upsert_budget(&self, budget: RateBudget) {
        let mut map = self.buckets.lock().await;
        map.insert(
            budget.key,
            SlidingWindowBucket::new(budget.max_requests, budget.window),
        );
    }

    /// Wait until all matching engine-wide budgets (`Global`, `Host`, `SessionSlot`) permit 1 request.
    pub async fn acquire(&self, host: &str, session_slot: Option<&str>) {
        let keys = {
            let mut k = vec![
                RateBudgetKey::Global,
                RateBudgetKey::Host {
                    host: host.to_ascii_lowercase(),
                },
            ];
            if let Some(slot) = session_slot {
                k.push(RateBudgetKey::SessionSlot {
                    slot_id: slot.to_string(),
                });
            }
            k
        };

        loop {
            let max_wait = {
                let mut map = self.buckets.lock().await;
                if map.is_empty() {
                    return;
                }
                let now = Instant::now();
                let mut needed_wait: Option<Duration> = None;

                // First check if any matching bucket requires waiting before consuming tokens.
                for key in &keys {
                    if let Some(bucket) = map.get_mut(key) {
                        while let Some(&front) = bucket.timestamps.front() {
                            if now.duration_since(front) >= bucket.window {
                                bucket.timestamps.pop_front();
                            } else {
                                break;
                            }
                        }
                        if (bucket.timestamps.len() as u32) >= bucket.max_requests {
                            let oldest = *bucket.timestamps.front().unwrap();
                            let w = bucket.window.saturating_sub(now.duration_since(oldest));
                            needed_wait = Some(needed_wait.map_or(w, |cur| cur.max(w)));
                        }
                    }
                }

                if needed_wait.is_none() {
                    for key in &keys {
                        if let Some(bucket) = map.get_mut(key) {
                            let _ = bucket.try_reserve(now);
                        }
                    }
                    return;
                }
                needed_wait.unwrap().max(Duration::from_millis(1))
            };
            tokio::time::sleep(max_wait).await;
        }
    }
}

/// Dynamically resizable async concurrency limiter so `jobs.updateRate` and `AutoTuneController`
/// can adjust in-flight parallelism up or down live without restarting the job.
#[derive(Clone)]
pub struct DynamicConcurrencyGate {
    inner: Arc<DynamicGateInner>,
}

struct DynamicGateInner {
    state: std::sync::Mutex<GateState>,
    notify: Notify,
}

struct GateState {
    limit: usize,
    in_flight: usize,
}

pub struct DynamicConcurrencyPermit {
    inner: Arc<DynamicGateInner>,
}

impl Drop for DynamicConcurrencyPermit {
    fn drop(&mut self) {
        {
            let mut st = self.inner.state.lock().unwrap();
            st.in_flight = st.in_flight.saturating_sub(1);
        }
        self.inner.notify.notify_one();
    }
}

impl DynamicConcurrencyGate {
    pub fn new(initial_limit: usize) -> Self {
        Self {
            inner: Arc::new(DynamicGateInner {
                state: std::sync::Mutex::new(GateState {
                    limit: initial_limit.max(1),
                    in_flight: 0,
                }),
                notify: Notify::new(),
            }),
        }
    }

    pub fn set_limit(&self, new_limit: usize) {
        let clamped = new_limit.max(1);
        let grew = {
            let mut st = self.inner.state.lock().unwrap();
            let old = st.limit;
            st.limit = clamped;
            clamped > old
        };
        if grew {
            self.inner.notify.notify_waiters();
        }
    }

    pub fn limit(&self) -> usize {
        self.inner.state.lock().unwrap().limit
    }

    pub fn in_flight(&self) -> usize {
        self.inner.state.lock().unwrap().in_flight
    }

    pub async fn acquire(&self) -> DynamicConcurrencyPermit {
        loop {
            let notified = self.inner.notify.notified();
            {
                let mut st = self.inner.state.lock().unwrap();
                if st.in_flight < st.limit {
                    st.in_flight += 1;
                    return DynamicConcurrencyPermit {
                        inner: self.inner.clone(),
                    };
                }
            }
            notified.await;
        }
    }
}

/// Hot-updatable per-job RPS pacer supporting live `update_rate`, jitter, and safety throttling.
pub struct JobRateLimiter {
    state: Mutex<RateLimiterState>,
}

struct RateLimiterState {
    policy: RatePolicy,
    effective_rps: Option<f64>,
    next_allowed: Instant,
    /// Nothing is sent before this, whatever the rate.
    held_until: Option<Instant>,
    /// The turns since `counted_since`, to know the rate of a job that has no limit.
    turns: u64,
    counted_since: Instant,
    /// The rate over the second before `counted_since`.
    last_rate: Option<f64>,
}

/// A rate is taken from no shorter a time. A job starts as many requests as it may have in flight within a
/// moment, and that burst is not the rate at which it sends.
const SHORTEST_RATE_SPAN: Duration = Duration::from_millis(100);
/// After this long, the count of turns starts again.
const RATE_SPAN: Duration = Duration::from_secs(1);

impl JobRateLimiter {
    pub fn new(policy: RatePolicy) -> Self {
        let effective_rps = policy
            .requests_per_second
            .or_else(|| policy.auto_tune.as_ref().and_then(|a| a.max_rps));
        Self {
            state: Mutex::new(RateLimiterState {
                policy,
                effective_rps,
                next_allowed: Instant::now(),
                held_until: None,
                turns: 0,
                counted_since: Instant::now(),
                last_rate: None,
            }),
        }
    }

    pub async fn update_policy(&self, policy: RatePolicy) {
        let mut st = self.state.lock().await;
        st.effective_rps = policy
            .requests_per_second
            .or_else(|| policy.auto_tune.as_ref().and_then(|a| a.max_rps));
        st.policy = policy;
    }

    pub async fn set_effective_rps(&self, rps: Option<f64>) {
        let mut st = self.state.lock().await;
        st.effective_rps = rps;
    }

    /// Step down effective RPS by `factor` (e.g. 0.5) down to `min_floor`.
    pub async fn throttle(&self, factor: f32, min_floor: f64) -> Option<f64> {
        let mut st = self.state.lock().await;
        // Without a limit, the step down starts from the rate at which the job really sends.
        let counted_for = st.counted_since.elapsed();
        let observed = match counted_for >= SHORTEST_RATE_SPAN && st.turns > 0 {
            true => Some(st.turns as f64 / counted_for.as_secs_f64()),
            false => st.last_rate,
        };
        let current = st.effective_rps.or(observed).unwrap_or(50.0);
        let next = (current * factor as f64).max(min_floor.max(0.1));
        st.effective_rps = Some(next);
        Some(next)
    }

    /// Lets no request have its turn for this long, such as after a `Retry-After`.
    pub async fn hold_for(&self, duration: Duration) {
        let until = Instant::now() + duration;
        let mut st = self.state.lock().await;
        st.held_until = Some(st.held_until.map_or(until, |held| held.max(until)));
    }

    pub async fn effective_rps(&self) -> Option<f64> {
        self.state.lock().await.effective_rps
    }

    pub async fn max_concurrency(&self) -> usize {
        let st = self.state.lock().await;
        if let Some(at) = &st.policy.auto_tune {
            if at.enabled {
                return at
                    .initial_concurrency
                    .clamp(at.min_concurrency.max(1), at.max_concurrency.max(1));
            }
        }
        st.policy.max_concurrency.max(1)
    }

    /// Wait until the next dispatch slot is available according to effective RPS and jitter.
    pub async fn acquire_pace(&self) {
        let (sleep_dur, jitter_max) = {
            let mut st = self.state.lock().await;
            let jitter = st.policy.jitter;
            let now = Instant::now();
            let counted_for = now.duration_since(st.counted_since);
            if counted_for >= RATE_SPAN {
                st.last_rate = Some(st.turns as f64 / counted_for.as_secs_f64());
                st.turns = 0;
                st.counted_since = now;
            }
            st.turns += 1;
            let held = match st.held_until {
                Some(until) if until > now => until.duration_since(now),
                _ => {
                    st.held_until = None;
                    Duration::ZERO
                }
            };
            match st.effective_rps {
                Some(rps) if rps > 0.0 => {
                    let interval = Duration::from_secs_f64(1.0 / rps);
                    // After a hold, the turns go on at the rate, and not all at once.
                    st.next_allowed = st.next_allowed.max(now + held);
                    let wait = if now >= st.next_allowed {
                        st.next_allowed = now + interval;
                        Duration::ZERO
                    } else {
                        let w = st.next_allowed.duration_since(now);
                        st.next_allowed += interval;
                        w
                    };
                    (wait, jitter)
                }
                _ => (held, jitter),
            }
        };

        let extra_jitter = if !jitter_max.is_zero() {
            let max_us = jitter_max.as_micros().min(u64::MAX as u128) as u64;
            if max_us > 0 {
                Duration::from_micros(rand::thread_rng().gen_range(0..=max_us))
            } else {
                Duration::ZERO
            }
        } else {
            Duration::ZERO
        };

        let total_sleep = sleep_dur + extra_jitter;
        if !total_sleep.is_zero() {
            tokio::time::sleep(total_sleep).await;
        }
    }
}

/// Decision emitted by `AutoTuneController` when concurrency or RPS is adjusted.
#[derive(Clone, Debug)]
pub struct AutoTuneAdjustment {
    pub old_concurrency: usize,
    pub new_concurrency: usize,
    pub effective_rps: Option<f64>,
    pub observed_rps: f64,
    pub p95_ttfb_ms: Option<f64>,
    pub reason: String,
}

/// Closed-loop adaptive concurrency & rate controller combining:
/// - Baseline TTFB calibration
/// - Exponential slow-start until first congestion/plateau signal
/// - Throughput-aware AIMD ramp-up (avoids piling up queue depth once RPS plateaus)
/// - Proactive latency-knee backoff (`p95_ttfb > baseline * latency_knee_multiplier`)
/// - Immediate multiplicative backoff + cooldown on `429`/`503`/transport errors
pub struct AutoTuneController {
    policy: AutoTunePolicy,
    current_concurrency: usize,
    soft_ceiling: Option<usize>,
    in_slow_start: bool,
    baseline_samples: Vec<f64>,
    baseline_ttfb_ms: Option<f64>,

    window_start: Instant,
    window_ok: usize,
    window_ttfbs_ms: Vec<f64>,
    last_observed_rps: f64,
    prev_ramp_rps: Option<f64>,
    cooldown_until: Option<Instant>,
    clean_windows_since_limit: usize,
}

impl AutoTuneController {
    pub fn new(policy: AutoTunePolicy) -> Self {
        let min_c = policy.min_concurrency.max(1);
        let max_c = policy.max_concurrency.max(min_c);
        let init_c = policy.initial_concurrency.clamp(min_c, max_c);
        Self {
            policy,
            current_concurrency: init_c,
            soft_ceiling: None,
            in_slow_start: true,
            baseline_samples: Vec::new(),
            baseline_ttfb_ms: None,
            window_start: Instant::now(),
            window_ok: 0,
            window_ttfbs_ms: Vec::new(),
            last_observed_rps: 0.0,
            prev_ramp_rps: None,
            cooldown_until: None,
            clean_windows_since_limit: 0,
        }
    }

    pub fn current_concurrency(&self) -> usize {
        self.current_concurrency
    }

    pub fn last_observed_rps(&self) -> f64 {
        self.last_observed_rps
    }

    pub fn observe(
        &mut self,
        ttfb: Option<Duration>,
        status_code: Option<u16>,
        is_transport_error: bool,
        retry_after: Option<Duration>,
        exclude_from_drift: bool,
    ) -> Option<AutoTuneAdjustment> {
        if !self.policy.enabled {
            return None;
        }
        let now = Instant::now();
        let min_c = self.policy.min_concurrency.max(1);
        let max_c = self.policy.max_concurrency.max(min_c);

        // 1. Immediate reactive backoff on hard congestion signals (429 / 503 / transport errors).
        let hard_reason = if is_transport_error {
            Some("transport_error_backoff")
        } else if status_code == Some(429) {
            Some("rate_limit_429_backoff")
        } else if status_code == Some(503) {
            Some("service_unavailable_503_backoff")
        } else {
            None
        };

        if let Some(reason) = hard_reason {
            let elapsed = now.duration_since(self.window_start).as_secs_f64().max(0.001);
            let obs_rps = self.window_ok as f64 / elapsed;
            if self.window_ok > 0 {
                self.last_observed_rps = obs_rps;
            }
            let p95 = percentile(&self.window_ttfbs_ms, 0.95);

            self.in_slow_start = false;
            self.clean_windows_since_limit = 0;

            let old_c = self.current_concurrency;
            let learned_ceil = ((old_c as f64 * 0.85).floor() as usize).max(min_c);
            self.soft_ceiling = Some(match self.soft_ceiling {
                Some(prev) => prev.min(learned_ceil),
                None => learned_ceil,
            });

            let new_c = ((old_c as f64 * self.policy.error_backoff_factor).floor() as usize)
                .clamp(min_c, max_c);
            self.current_concurrency = new_c;

            let base_cd = Duration::from_millis(self.policy.cooldown_after_limit_ms);
            let cd = retry_after.map_or(base_cd, |ra| ra.max(base_cd));
            self.cooldown_until = Some(now + cd);
            self.reset_window(now);

            return Some(AutoTuneAdjustment {
                old_concurrency: old_c,
                new_concurrency: new_c,
                effective_rps: self.policy.max_rps,
                observed_rps: self.last_observed_rps,
                p95_ttfb_ms: p95,
                reason: reason.to_string(),
            });
        }

        // 2. Record clean response sample.
        self.window_ok += 1;
        if !exclude_from_drift {
            if let Some(d) = ttfb {
                let ms = d.as_secs_f64() * 1000.0;
                if self.baseline_ttfb_ms.is_none() {
                    self.baseline_samples.push(ms);
                    if self.baseline_samples.len() >= self.policy.calibration_samples.max(3) {
                        self.baseline_ttfb_ms = percentile(&self.baseline_samples, 0.50);
                    }
                } else {
                    self.window_ttfbs_ms.push(ms);
                }
            }
        }

        // 3. Evaluate probe window once probe_interval_ms has elapsed and enough samples arrived.
        let probe_dur = Duration::from_millis(self.policy.probe_interval_ms.max(50));
        if now.duration_since(self.window_start) < probe_dur || self.window_ok < 4 {
            return None;
        }

        let elapsed = now.duration_since(self.window_start).as_secs_f64().max(0.001);
        let observed_rps = self.window_ok as f64 / elapsed;
        self.last_observed_rps = observed_rps;
        let p95_ms = percentile(&self.window_ttfbs_ms, 0.95);

        // Proactive latency-knee detection (queueing delay rising before errors occur).
        if let (Some(base), Some(p95)) = (self.baseline_ttfb_ms, p95_ms) {
            let ratio = p95 / base.max(0.1);
            let delta = p95 - base;
            if ratio >= self.policy.latency_knee_multiplier
                && delta >= self.policy.latency_knee_min_ms as f64
            {
                self.in_slow_start = false;
                self.clean_windows_since_limit = 0;
                let old_c = self.current_concurrency;
                let new_c = ((old_c as f64 * self.policy.latency_backoff_factor).floor() as usize)
                    .clamp(min_c, max_c);
                self.current_concurrency = new_c;
                self.prev_ramp_rps = Some(observed_rps);
                self.reset_window(now);
                if new_c != old_c {
                    return Some(AutoTuneAdjustment {
                        old_concurrency: old_c,
                        new_concurrency: new_c,
                        effective_rps: self.policy.max_rps,
                        observed_rps,
                        p95_ttfb_ms: Some(p95),
                        reason: format!(
                            "latency_knee_backoff (p95={p95:.1}ms vs base={base:.1}ms)"
                        ),
                    });
                }
                return None;
            }
        }

        // Still inside post-limit cooldown? Wait before probing upward.
        if let Some(until) = self.cooldown_until {
            if now < until {
                self.reset_window(now);
                return None;
            }
            self.cooldown_until = None;
        }

        self.clean_windows_since_limit += 1;
        // Gently relax soft ceiling after 3 consecutive clean windows.
        if self.clean_windows_since_limit >= 3 {
            if let Some(ceil) = &mut self.soft_ceiling {
                *ceil = (*ceil + 1).min(max_c);
            }
            self.clean_windows_since_limit = 0;
        }

        // Throughput-plateau guard in steady-state AIMD: don't blindly pile up concurrency
        // once throughput stops improving.
        if !self.in_slow_start {
            if let Some(prev_rps) = self.prev_ramp_rps {
                if self.current_concurrency >= 8 && observed_rps < prev_rps * 1.02 {
                    self.prev_ramp_rps = Some(observed_rps.max(prev_rps * 0.98));
                    self.reset_window(now);
                    return None;
                }
            }
        }

        let effective_max = self.soft_ceiling.map_or(max_c, |c| c.min(max_c));
        let old_c = self.current_concurrency;
        let next_c = if self.in_slow_start {
            (((old_c as f64) * self.policy.slow_start_multiplier).ceil() as usize)
                .max(old_c + 1)
                .min(effective_max)
        } else {
            (old_c + self.policy.additive_step.max(1)).min(effective_max)
        };

        let reason = if self.in_slow_start {
            "slow_start_ramp"
        } else {
            "aimd_ramp"
        };

        self.prev_ramp_rps = Some(observed_rps);
        self.current_concurrency = next_c;
        self.reset_window(now);

        if next_c != old_c {
            Some(AutoTuneAdjustment {
                old_concurrency: old_c,
                new_concurrency: next_c,
                effective_rps: self.policy.max_rps,
                observed_rps,
                p95_ttfb_ms: p95_ms,
                reason: reason.to_string(),
            })
        } else {
            None
        }
    }

    fn reset_window(&mut self, now: Instant) {
        self.window_start = now;
        self.window_ok = 0;
        self.window_ttfbs_ms.clear();
    }
}

fn percentile(samples: &[f64], p: f64) -> Option<f64> {
    if samples.is_empty() {
        return None;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = (((sorted.len() - 1) as f64) * p).round() as usize;
    sorted.get(idx).copied()
}

/// Content-addressed payload set store (`sha256:<hex>` -> list of payloads).
#[derive(Clone, Default)]
pub struct PayloadStore {
    inner: Arc<Mutex<HashMap<String, Arc<Vec<String>>>>>,
}

impl PayloadStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn compute_hash(items: &[String]) -> String {
        let mut hasher = Sha256::new();
        for item in items {
            hasher.update((item.len() as u64).to_be_bytes());
            hasher.update(item.as_bytes());
        }
        format!("sha256:{}", hex::encode(hasher.finalize()))
    }

    pub async fn put(&self, items: Vec<String>) -> (String, usize) {
        let hash = Self::compute_hash(&items);
        let count = items.len();
        self.inner
            .lock()
            .await
            .insert(hash.clone(), Arc::new(items));
        (hash, count)
    }

    pub async fn has(&self, sha256: &str) -> Option<usize> {
        self.inner.lock().await.get(sha256).map(|v| v.len())
    }

    pub async fn get(&self, sha256: &str) -> Option<Arc<Vec<String>>> {
        self.inner.lock().await.get(sha256).cloned()
    }
}
