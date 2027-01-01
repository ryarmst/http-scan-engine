//! Safe-Scan Health Monitor & Circuit Breaker:
//! per-endpoint (`baseline_key`) latency drift detection with absolute noise floor and
//! `expected_delay` exemptions, transport error spikes, 5xx spikes, and `429`/`Retry-After`.

use std::collections::{HashMap, VecDeque};
use std::time::Duration;

use engine_core::{
    CircuitState, ExchangeMetrics, HealthSnapshot, LatencyStat, SafetyPolicy, WireResponse,
};

#[derive(Clone, Debug)]
pub enum HealthDecision {
    Continue,
    Cooldown {
        duration: Duration,
        rule: String,
        detail: String,
    },
    Throttle {
        rule: String,
        detail: String,
    },
    Pause {
        rule: String,
        detail: String,
    },
}

impl HealthDecision {
    /// The one that holds the job back more.
    pub(crate) fn or_worse(self, other: Self) -> Self {
        let weight = |d: &Self| match d {
            Self::Continue => (0, Duration::ZERO),
            Self::Throttle { .. } => (1, Duration::ZERO),
            Self::Cooldown { duration, .. } => (2, *duration),
            Self::Pause { .. } => (3, Duration::ZERO),
        };
        if weight(&other) > weight(&self) { other } else { self }
    }
}

struct EndpointLatencyTracker {
    calibration: Vec<f64>,
    baseline_p50_ms: Option<f64>,
    baseline_p95_ms: Option<f64>,
    window: VecDeque<f64>,
}

impl EndpointLatencyTracker {
    fn new(cap: usize) -> Self {
        Self {
            calibration: Vec::with_capacity(cap),
            baseline_p50_ms: None,
            baseline_p95_ms: None,
            window: VecDeque::with_capacity(cap),
        }
    }

    fn record(&mut self, ttfb_ms: f64, baseline_samples: usize, window_size: usize) {
        if self.baseline_p50_ms.is_none() {
            self.calibration.push(ttfb_ms);
            if self.calibration.len() >= baseline_samples.max(1) {
                self.baseline_p50_ms = Some(percentile(&self.calibration, 0.50));
                self.baseline_p95_ms = Some(percentile(&self.calibration, 0.95));
            }
            return;
        }
        if self.window.len() >= window_size.max(1) {
            self.window.pop_front();
        }
        self.window.push_back(ttfb_ms);
    }

    fn drift_info(&self, stat: LatencyStat) -> Option<(f64, f64, f64, usize)> {
        let base = match stat {
            LatencyStat::P50 => self.baseline_p50_ms?,
            LatencyStat::P95 => self.baseline_p95_ms?,
        };
        if self.window.is_empty() {
            return None;
        }
        let samples: Vec<f64> = self.window.iter().copied().collect();
        let cur = match stat {
            LatencyStat::P50 => percentile(&samples, 0.50),
            LatencyStat::P95 => percentile(&samples, 0.95),
        };
        let ratio = if base > 0.001 { cur / base } else { 1.0 };
        Some((base, cur, ratio, samples.len()))
    }
}

pub struct HealthMonitor {
    policy: SafetyPolicy,
    circuit_state: CircuitState,
    endpoints: HashMap<String, EndpointLatencyTracker>,
    /// Rolling outcome window: `true` = transport error.
    error_window: VecDeque<bool>,
    consecutive_errors: usize,
    /// Rolling status window: `true` = 5xx.
    status_5xx_window: VecDeque<bool>,
    /// Rolling 429 window: `true` = 429.
    status_429_window: VecDeque<bool>,
    last_baseline_p50: Option<f64>,
    last_window_p50: Option<f64>,
    last_drift_ratio: Option<f64>,
}

impl HealthMonitor {
    pub fn new(policy: SafetyPolicy) -> Self {
        let win = policy.window_size.max(1);
        Self {
            policy,
            circuit_state: CircuitState::Closed,
            endpoints: HashMap::new(),
            error_window: VecDeque::with_capacity(win),
            consecutive_errors: 0,
            status_5xx_window: VecDeque::with_capacity(win),
            status_429_window: VecDeque::with_capacity(win),
            last_baseline_p50: None,
            last_window_p50: None,
            last_drift_ratio: None,
        }
    }

    pub fn reset_after_resume(&mut self) {
        self.circuit_state = CircuitState::Closed;
        self.consecutive_errors = 0;
        self.error_window.clear();
        self.status_5xx_window.clear();
        self.status_429_window.clear();
        for ep in self.endpoints.values_mut() {
            ep.window.clear();
        }
    }

    pub fn record_transport_error(&mut self) -> HealthDecision {
        if !self.policy.enabled {
            return HealthDecision::Continue;
        }
        self.consecutive_errors += 1;
        push_bounded(&mut self.error_window, true, self.policy.window_size);

        if let Some(max_consec) = self.policy.max_consecutive_errors {
            if self.consecutive_errors >= max_consec {
                self.circuit_state = CircuitState::OpenPaused;
                return HealthDecision::Pause {
                    rule: "consecutive_errors".into(),
                    detail: format!(
                        "{} consecutive transport/timeout errors reached limit {max_consec}",
                        self.consecutive_errors
                    ),
                };
            }
        }
        if let Some(max_rate) = self.policy.max_error_rate {
            if self.error_window.len() >= (self.policy.window_size / 2).max(5) {
                let rate = ratio_true(&self.error_window);
                if rate > max_rate {
                    self.circuit_state = CircuitState::OpenPaused;
                    return HealthDecision::Pause {
                        rule: "error_rate".into(),
                        detail: format!(
                            "transport error rate {:.1}% exceeded {:.1}%",
                            rate * 100.0,
                            max_rate * 100.0
                        ),
                    };
                }
            }
        }
        HealthDecision::Continue
    }

    pub fn record_response(
        &mut self,
        baseline_key: &str,
        resp: &WireResponse,
        metrics: &ExchangeMetrics,
        expected_delay: Option<Duration>,
        exclude_from_drift: bool,
    ) -> HealthDecision {
        if !self.policy.enabled {
            return HealthDecision::Continue;
        }

        self.consecutive_errors = 0;
        push_bounded(&mut self.error_window, false, self.policy.window_size);

        let status = metrics.status_code.unwrap_or(0);
        let is_5xx = (500..=599).contains(&status);
        let is_429 = status == 429;
        push_bounded(&mut self.status_5xx_window, is_5xx, self.policy.window_size);
        push_bounded(&mut self.status_429_window, is_429, self.policy.window_size);

        // 1. Check 429 / Retry-After first.
        if is_429 {
            let count_429 = self.status_429_window.iter().filter(|&&b| b).count();
            if let Some(max_429) = self.policy.max_429_in_window {
                if count_429 >= max_429 {
                    self.circuit_state = CircuitState::OpenPaused;
                    return HealthDecision::Pause {
                        rule: "rate_limit_429".into(),
                        detail: format!(
                            "received {count_429} HTTP 429 responses in rolling window (limit {max_429})"
                        ),
                    };
                }
            }
            if self.policy.respect_retry_after {
                if let Some(retry_hdr) = resp.header(b"retry-after") {
                    if let Ok(secs) = retry_hdr.value_str_lossy().trim().parse::<u64>() {
                        self.circuit_state = CircuitState::Throttled;
                        return HealthDecision::Cooldown {
                            duration: Duration::from_secs(secs.min(120)),
                            rule: "retry_after".into(),
                            detail: format!("HTTP 429 Retry-After: {secs}s"),
                        };
                    }
                }
            }
            self.circuit_state = CircuitState::Throttled;
            return HealthDecision::Throttle {
                rule: "rate_limit_429".into(),
                detail: "HTTP 429 detected; stepping down rate".into(),
            };
        }

        // 2. Check 5xx rate spikes.
        if let Some(max_5xx) = self.policy.max_5xx_rate {
            if self.status_5xx_window.len() >= (self.policy.window_size / 2).max(5) {
                let rate = ratio_true(&self.status_5xx_window);
                if rate > max_5xx {
                    if self.circuit_state == CircuitState::Throttled {
                        self.circuit_state = CircuitState::OpenPaused;
                        return HealthDecision::Pause {
                            rule: "server_5xx_rate".into(),
                            detail: format!(
                                "5xx rate {:.1}% exceeded {:.1}% after throttling",
                                rate * 100.0,
                                max_5xx * 100.0
                            ),
                        };
                    } else {
                        self.circuit_state = CircuitState::Throttled;
                        return HealthDecision::Throttle {
                            rule: "server_5xx_rate".into(),
                            detail: format!(
                                "5xx rate {:.1}% exceeded {:.1}%",
                                rate * 100.0,
                                max_5xx * 100.0
                            ),
                        };
                    }
                }
            }
        }

        // 3. Per-endpoint latency drift detection (honoring expected_delay & exclude_from_drift).
        if !exclude_from_drift {
            if let Some(rule) = &self.policy.latency_drift {
                let raw_ttfb_ms = metrics
                    .timings
                    .ttfb
                    .unwrap_or(metrics.timings.total)
                    .as_secs_f64()
                    * 1000.0;
                let adjusted_ms = match expected_delay {
                    Some(d) => (raw_ttfb_ms - d.as_secs_f64() * 1000.0).max(0.0),
                    None => raw_ttfb_ms,
                };

                let tracker = self
                    .endpoints
                    .entry(baseline_key.to_string())
                    .or_insert_with(|| EndpointLatencyTracker::new(self.policy.window_size));
                tracker.record(
                    adjusted_ms,
                    self.policy.baseline_samples,
                    self.policy.window_size,
                );

                if let Some((base, cur, ratio, sample_count)) = tracker.drift_info(rule.metric) {
                    self.last_baseline_p50 = tracker.baseline_p50_ms;
                    self.last_window_p50 = Some(cur);
                    self.last_drift_ratio = Some(ratio);

                    let abs_inc = cur - base;
                    let min_samples = (self.policy.baseline_samples / 2).max(3);
                    if sample_count >= min_samples
                        && abs_inc >= rule.min_absolute_increase_ms as f64
                    {
                        if ratio >= rule.pause_multiplier {
                            self.circuit_state = CircuitState::OpenPaused;
                            return HealthDecision::Pause {
                                rule: "latency_drift".into(),
                                detail: format!(
                                    "endpoint '{baseline_key}' latency drifted {ratio:.2}x ({base:.1}ms -> {cur:.1}ms)"
                                ),
                            };
                        } else if ratio >= rule.throttle_multiplier
                            && self.circuit_state == CircuitState::Closed
                        {
                            self.circuit_state = CircuitState::Throttled;
                            return HealthDecision::Throttle {
                                rule: "latency_drift".into(),
                                detail: format!(
                                    "endpoint '{baseline_key}' latency drifted {ratio:.2}x ({base:.1}ms -> {cur:.1}ms)"
                                ),
                            };
                        }
                    }
                }
            }
        }

        HealthDecision::Continue
    }

    pub fn snapshot(&self, effective_rps: Option<f64>) -> HealthSnapshot {
        HealthSnapshot {
            circuit_state: self.circuit_state,
            baseline_p50_ms: self.last_baseline_p50,
            window_p50_ms: self.last_window_p50,
            latency_drift_ratio: self.last_drift_ratio,
            window_error_rate: ratio_true(&self.error_window),
            window_5xx_rate: ratio_true(&self.status_5xx_window),
            window_429_count: self.status_429_window.iter().filter(|&&b| b).count(),
            effective_rps,
            current_concurrency: None,
            observed_rps: None,
        }
    }
}

fn push_bounded(deque: &mut VecDeque<bool>, val: bool, cap: usize) {
    if deque.len() >= cap.max(1) {
        deque.pop_front();
    }
    deque.push_back(val);
}

fn ratio_true(deque: &VecDeque<bool>) -> f32 {
    if deque.is_empty() {
        return 0.0;
    }
    let trues = deque.iter().filter(|&&b| b).count();
    trues as f32 / deque.len() as f32
}

fn percentile(samples: &[f64], p: f64) -> f64 {
    if samples.is_empty() {
        return 0.0;
    }
    let mut sorted = samples.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}
