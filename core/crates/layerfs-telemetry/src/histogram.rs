//! Bounded, lock-free latency histograms for read/write diagnostics.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

/// Number of fixed log2-linear sub-buckets in [`AtomicLatencyHistogram`].
///
/// Covers `[0, 1 us)` through `[29.36 s, 33.55 s)` plus an overflow tail bucket,
/// occupying a constant 800 bytes per histogram with zero heap allocation.
pub const LATENCY_BUCKETS: usize = 96;

/// Maps a duration in microseconds to its bucket index in `0..LATENCY_BUCKETS`.
#[inline]
pub fn bucket_for_us(us: u64) -> usize {
    if us < 4 {
        return us as usize;
    }
    let msb = (63 - us.leading_zeros()) as usize;
    let shift = msb - 2;
    let sub = ((us >> shift) & 0b11) as usize;
    let idx = 4 + (msb - 2) * 4 + sub;
    idx.min(LATENCY_BUCKETS - 1)
}

/// Inclusive lower bound in microseconds for `idx`.
#[inline]
pub fn bucket_lower_us(idx: usize) -> u64 {
    if idx < 4 {
        return idx as u64;
    }
    let adjusted = idx.min(LATENCY_BUCKETS - 1) - 4;
    let msb = 2 + adjusted / 4;
    let sub = (adjusted % 4) as u64;
    let shift = msb - 2;
    (4 + sub) << shift
}

/// Exclusive upper bound in microseconds for `idx` (except the overflow bucket).
#[inline]
pub fn bucket_upper_us(idx: usize) -> u64 {
    if idx < 4 {
        return (idx as u64) + 1;
    }
    let adjusted = idx.min(LATENCY_BUCKETS - 1) - 4;
    let msb = 2 + adjusted / 4;
    let sub = (adjusted % 4) as u64;
    let shift = msb - 2;
    (4 + sub + 1) << shift
}

/// Lock-free, bounded-memory latency histogram using `Relaxed` atomics.
pub struct AtomicLatencyHistogram {
    count: AtomicU64,
    sum_ns: AtomicU64,
    min_ns: AtomicU64,
    max_ns: AtomicU64,
    buckets: [AtomicU64; LATENCY_BUCKETS],
}

impl Default for AtomicLatencyHistogram {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for AtomicLatencyHistogram {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AtomicLatencyHistogram")
            .field("snapshot", &self.snapshot())
            .finish()
    }
}

impl AtomicLatencyHistogram {
    /// Creates an empty histogram.
    pub fn new() -> Self {
        Self {
            count: AtomicU64::new(0),
            sum_ns: AtomicU64::new(0),
            min_ns: AtomicU64::new(u64::MAX),
            max_ns: AtomicU64::new(0),
            buckets: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// Records a measured [`Duration`].
    #[inline]
    pub fn record_duration(&self, elapsed: Duration) {
        let ns = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        self.record_ns(ns);
    }

    /// Records a latency sample in nanoseconds.
    #[inline]
    pub fn record_ns(&self, ns: u64) {
        self.count.fetch_add(1, Ordering::Relaxed);
        self.sum_ns.fetch_add(ns, Ordering::Relaxed);
        self.min_ns.fetch_min(ns, Ordering::Relaxed);
        self.max_ns.fetch_max(ns, Ordering::Relaxed);
        let idx = bucket_for_us(ns / 1_000);
        self.buckets[idx].fetch_add(1, Ordering::Relaxed);
    }

    /// Resets all counters and buckets to zero.
    pub fn reset(&self) {
        self.count.store(0, Ordering::Relaxed);
        self.sum_ns.store(0, Ordering::Relaxed);
        self.min_ns.store(u64::MAX, Ordering::Relaxed);
        self.max_ns.store(0, Ordering::Relaxed);
        for bucket in &self.buckets {
            bucket.store(0, Ordering::Relaxed);
        }
    }

    /// Captures a point-in-time [`LatencySnapshot`].
    pub fn snapshot(&self) -> LatencySnapshot {
        let count = self.count.load(Ordering::Relaxed);
        let sum_ns = self.sum_ns.load(Ordering::Relaxed);
        let raw_min = self.min_ns.load(Ordering::Relaxed);
        let max_ns = self.max_ns.load(Ordering::Relaxed);
        let buckets = std::array::from_fn(|i| self.buckets[i].load(Ordering::Relaxed));
        LatencySnapshot {
            count,
            sum_ns,
            min_ns: if count == 0 || raw_min == u64::MAX {
                0
            } else {
                raw_min
            },
            max_ns,
            buckets,
        }
    }
}

/// Full bounded snapshot including raw bucket counts for exact delta/aggregation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LatencySnapshot {
    /// Total observed samples.
    pub count: u64,
    /// Cumulative latency in nanoseconds.
    pub sum_ns: u64,
    /// Minimum observed latency in nanoseconds (`0` when `count == 0`).
    pub min_ns: u64,
    /// Maximum observed latency in nanoseconds (`0` when `count == 0`).
    pub max_ns: u64,
    /// Sample counts per bucket.
    pub buckets: [u64; LATENCY_BUCKETS],
}

impl Default for LatencySnapshot {
    fn default() -> Self {
        Self {
            count: 0,
            sum_ns: 0,
            min_ns: 0,
            max_ns: 0,
            buckets: [0; LATENCY_BUCKETS],
        }
    }
}

impl LatencySnapshot {
    /// Accumulates `other` into `self` (used across writer + reader sessions).
    pub fn accumulate(&mut self, other: &Self) {
        if other.count == 0 {
            return;
        }
        if self.count == 0 {
            self.min_ns = other.min_ns;
        } else {
            self.min_ns = self.min_ns.min(other.min_ns);
        }
        self.max_ns = self.max_ns.max(other.max_ns);
        self.count = self.count.saturating_add(other.count);
        self.sum_ns = self.sum_ns.saturating_add(other.sum_ns);
        for (dst, src) in self.buckets.iter_mut().zip(other.buckets) {
            *dst = dst.saturating_add(src);
        }
    }

    /// Computes a window delta `self - before` (saturating per bucket).
    ///
    /// When `before` already contains samples (`before.count > 0`), `min_ns` and
    /// `max_ns` are derived window-locally from the delta's lowest/highest
    /// non-empty buckets so stale earlier extrema do not leak into the window.
    pub fn since(&self, before: &Self) -> Self {
        let mut buckets = [0u64; LATENCY_BUCKETS];
        let mut total = 0u64;
        for (idx, (a, b)) in self.buckets.iter().zip(before.buckets).enumerate() {
            let d = a.saturating_sub(b);
            buckets[idx] = d;
            total = total.saturating_add(d);
        }
        let count = self.count.saturating_sub(before.count).max(total);
        let (min_ns, max_ns) = if count == 0 {
            (0, 0)
        } else if before.count == 0 {
            (self.min_ns, self.max_ns)
        } else {
            let first = buckets.iter().position(|&c| c > 0);
            let last = buckets.iter().rposition(|&c| c > 0);
            match (first, last) {
                (Some(lo), Some(hi)) => {
                    let lo_ns = bucket_lower_us(lo).saturating_mul(1_000).max(self.min_ns);
                    let hi_ns = if hi == LATENCY_BUCKETS - 1 {
                        self.max_ns.max(lo_ns)
                    } else {
                        bucket_upper_us(hi)
                            .saturating_mul(1_000)
                            .min(self.max_ns)
                            .max(lo_ns)
                    };
                    (lo_ns, hi_ns)
                }
                _ => (self.min_ns, self.max_ns),
            }
        };
        Self {
            count,
            sum_ns: self.sum_ns.saturating_sub(before.sum_ns),
            min_ns,
            max_ns,
            buckets,
        }
    }

    /// Computes compact summary statistics (`p50_us`, `p95_us`, `p99_us`).
    pub fn summary(&self) -> LatencySummary {
        let total_from_buckets: u64 = self.buckets.iter().sum();
        if self.count == 0 || total_from_buckets == 0 {
            return LatencySummary::default();
        }
        let max_us = self.max_ns.div_ceil(1_000);
        let quantile = |num: u64, den: u64| -> u64 {
            let rank = (total_from_buckets.saturating_mul(num))
                .div_ceil(den)
                .max(1);
            let mut seen = 0u64;
            for (idx, &c) in self.buckets.iter().enumerate() {
                seen = seen.saturating_add(c);
                if seen >= rank {
                    let upper = bucket_upper_us(idx);
                    return if idx == LATENCY_BUCKETS - 1 {
                        max_us.max(upper)
                    } else if max_us > 0 {
                        upper.min(max_us)
                    } else {
                        upper
                    };
                }
            }
            max_us
        };
        LatencySummary {
            count: self.count,
            sum_ns: self.sum_ns,
            min_ns: self.min_ns,
            max_ns: self.max_ns,
            p50_us: quantile(50, 100),
            p95_us: quantile(95, 100),
            p99_us: quantile(99, 100),
        }
    }
}

/// Compact summary of a latency distribution exported in diagnostics.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LatencySummary {
    /// Total observed samples.
    pub count: u64,
    /// Cumulative latency in nanoseconds.
    pub sum_ns: u64,
    /// Minimum observed latency in nanoseconds.
    pub min_ns: u64,
    /// Maximum observed latency in nanoseconds.
    pub max_ns: u64,
    /// 50th percentile upper bound in microseconds.
    pub p50_us: u64,
    /// 95th percentile upper bound in microseconds.
    pub p95_us: u64,
    /// 99th percentile upper bound in microseconds.
    pub p99_us: u64,
}
