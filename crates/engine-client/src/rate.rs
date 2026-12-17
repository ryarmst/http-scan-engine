//! Engine-wide keyed `RateBudgetManager`, hot-updatable per-job `JobRateLimiter`,
//! and content-addressed `PayloadStore`.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use engine_core::{RateBudget, RateBudgetKey, RatePolicy};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;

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

/// Hot-updatable per-job RPS pacer supporting live `update_rate` and safety throttling.
pub struct JobRateLimiter {
    state: Mutex<RateLimiterState>,
}

struct RateLimiterState {
    policy: RatePolicy,
    effective_rps: Option<f64>,
    next_allowed: Instant,
}

impl JobRateLimiter {
    pub fn new(policy: RatePolicy) -> Self {
        let effective_rps = policy.requests_per_second;
        Self {
            state: Mutex::new(RateLimiterState {
                policy,
                effective_rps,
                next_allowed: Instant::now(),
            }),
        }
    }

    pub async fn update_policy(&self, policy: RatePolicy) {
        let mut st = self.state.lock().await;
        st.effective_rps = policy.requests_per_second;
        st.policy = policy;
    }

    /// Step down effective RPS by `factor` (e.g. 0.5) down to `min_floor`.
    pub async fn throttle(&self, factor: f32, min_floor: f64) -> Option<f64> {
        let mut st = self.state.lock().await;
        let current = st.effective_rps.unwrap_or(50.0);
        let next = (current * factor as f64).max(min_floor.max(0.1));
        st.effective_rps = Some(next);
        Some(next)
    }

    pub async fn effective_rps(&self) -> Option<f64> {
        self.state.lock().await.effective_rps
    }

    pub async fn max_concurrency(&self) -> usize {
        self.state.lock().await.policy.max_concurrency.max(1)
    }

    /// Wait until the next dispatch slot is available according to effective RPS.
    pub async fn acquire_pace(&self) {
        let sleep_dur = {
            let mut st = self.state.lock().await;
            let Some(rps) = st.effective_rps else {
                return;
            };
            if rps <= 0.0 {
                return;
            }
            let interval = Duration::from_secs_f64(1.0 / rps);
            let now = Instant::now();
            if now >= st.next_allowed {
                st.next_allowed = now + interval;
                Duration::ZERO
            } else {
                let wait = st.next_allowed.duration_since(now);
                st.next_allowed += interval;
                wait
            }
        };
        if !sleep_dur.is_zero() {
            tokio::time::sleep(sleep_dur).await;
        }
    }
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
