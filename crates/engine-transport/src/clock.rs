use std::sync::OnceLock;
use std::time::Instant;

static EPOCH: OnceLock<Instant> = OnceLock::new();

/// Process-wide monotonic nanoseconds since first clock read.
/// Used for exact cross-connection timing comparisons (e.g., batch send spread & TTFB).
pub fn mono_now_ns() -> u64 {
    let epoch = EPOCH.get_or_init(Instant::now);
    epoch.elapsed().as_nanos() as u64
}
