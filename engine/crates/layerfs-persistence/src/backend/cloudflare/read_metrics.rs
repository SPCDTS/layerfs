//! Bounded, toggleable read and prefetch diagnostics for [`super::objects::CloudflareStorage`].
//!
//! Records only aggregate counters, bounded latency histograms, and truncated
//! digest fingerprints; never stores paths, pack identifiers, or credentials.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

const HISTOGRAM_BUCKETS: usize = 24;
const SEEN_PACK_WINDOW: usize = 4096;

/// Upper bounds in nanoseconds for the 24-bucket logarithmic latency histogram.
const BUCKET_BOUNDS_NS: [u64; HISTOGRAM_BUCKETS - 1] = [
    100_000,         // 100 us
    250_000,         // 250 us
    500_000,         // 500 us
    1_000_000,       // 1 ms
    2_000_000,       // 2 ms
    5_000_000,       // 5 ms
    10_000_000,      // 10 ms
    15_000_000,      // 15 ms
    25_000_000,      // 25 ms
    40_000_000,      // 40 ms
    60_000_000,      // 60 ms
    100_000_000,     // 100 ms
    150_000_000,     // 150 ms
    250_000_000,     // 250 ms
    500_000_000,     // 500 ms
    1_000_000_000,   // 1 s
    2_000_000_000,   // 2 s
    4_000_000_000,   // 4 s
    8_000_000_000,   // 8 s
    12_000_000_000,  // 12 s
    16_000_000_000,  // 16 s
    24_000_000_000,  // 24 s
    30_000_000_000,  // 30 s
];

/// Snapshot of bounded Cloudflare read/prefetch diagnostics.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CloudflareReadMetrics {
    /// Whether detailed read diagnostics were enabled when this snapshot was taken.
    pub enabled: bool,
    /// Foreground whole-pack R2 GET requests issued.
    pub fg_whole_requests: u64,
    /// Foreground whole-pack R2 bytes downloaded.
    pub fg_whole_bytes: u64,
    /// Foreground ranged R2 GET requests issued.
    pub fg_range_requests: u64,
    /// Foreground ranged R2 bytes downloaded.
    pub fg_range_bytes: u64,
    /// Foreground whole-pack hits served from local `PackCache`.
    pub fg_cache_hits_whole: u64,
    /// Foreground ranged hits served from local `PackCache`.
    pub fg_cache_hits_range: u64,
    /// Foreground requests that waited on an in-flight download (coalesced).
    pub fg_coalesced_waits: u64,
    /// Foreground waits fulfilled by the in-flight download without a duplicate R2 GET.
    pub fg_coalesced_hits: u64,
    /// Foreground waits that hit the bounded wait timeout and fell back safely.
    pub fg_coalesced_timeouts: u64,
    /// Foreground waits that fell back because the leader failed, cancelled, or mismatched.
    pub fg_coalesced_fallbacks: u64,
    /// Cumulative nanoseconds foreground threads spent waiting on in-flight downloads.
    pub fg_coalesced_wait_ns: u64,
    /// Times an adaptive policy promoted a range request or hot pack to whole-pack cache.
    pub fg_range_to_whole_promotions: u64,
    /// Foreground R2 read failures.
    pub fg_failures: u64,
    /// Foreground R2 read cancellations (e.g., unmount/close abort).
    pub fg_cancellations: u64,
    /// Length or SHA-256 integrity rejections across foreground and background downloads.
    pub integrity_rejections: u64,
    /// Background prefetch R2 GET requests issued.
    pub bg_prefetch_requests: u64,
    /// Background prefetch R2 bytes downloaded.
    pub bg_prefetch_bytes: u64,
    /// Background prefetch packs verified and admitted to `PackCache`.
    pub bg_prefetch_packs_completed: u64,
    /// Background prefetch packs aborted due to cancellation.
    pub bg_prefetch_packs_cancelled: u64,
    /// Background prefetch packs that failed download or verification.
    pub bg_prefetch_packs_failed: u64,
    /// Background prefetch candidates skipped because already cached or in-flight.
    pub bg_prefetch_skipped_active: u64,
    /// Pack downloads targeting a digest already downloaded or concurrently in flight.
    pub duplicate_pack_downloads: u64,
    /// Number of prefetched packs subsequently read by at least one foreground operation.
    pub prefetched_packs_used: u64,
    /// Bytes of prefetched packs subsequently read by at least one foreground operation.
    pub prefetched_bytes_used: u64,
    /// Peak concurrent in-flight pack downloads observed.
    pub peak_inflight_downloads: u64,
    /// Peak `PackCache` disk usage observed in bytes.
    pub peak_cache_bytes: u64,
    /// Latency in nanoseconds of the first completed foreground R2/cache read op.
    pub fg_first_read_ns: u64,
    /// Total foreground read operations recorded in the latency histogram.
    pub fg_read_ops: u64,
    /// Bounded 24-bucket latency histogram counts for foreground read ops.
    pub fg_latency_buckets: [u64; HISTOGRAM_BUCKETS],
}

impl CloudflareReadMetrics {
    /// Estimates a percentile (e.g. `0.50` for P50, `0.95` for P95) in milliseconds
    /// from the bounded latency histogram.
    pub fn latency_percentile_ms(&self, quantile: f64) -> f64 {
        let total: u64 = self.fg_latency_buckets.iter().sum();
        if total == 0 {
            return 0.0;
        }
        let target = ((total as f64) * quantile.clamp(0.0, 1.0)).ceil().max(1.0) as u64;
        let mut cum = 0u64;
        for (idx, &count) in self.fg_latency_buckets.iter().enumerate() {
            cum += count;
            if cum >= target {
                let ns = BUCKET_BOUNDS_NS
                    .get(idx)
                    .copied()
                    .unwrap_or(30_000_000_000);
                return ns as f64 / 1_000_000.0;
            }
        }
        30_000.0
    }
}

/// Internal lock-free + bounded-window recorder owned by [`super::objects::CloudflareStorage`].
#[derive(Debug)]
pub(crate) struct ReadMetricsRecorder {
    enabled: AtomicBool,
    fg_whole_requests: AtomicU64,
    fg_whole_bytes: AtomicU64,
    fg_range_requests: AtomicU64,
    fg_range_bytes: AtomicU64,
    fg_cache_hits_whole: AtomicU64,
    fg_cache_hits_range: AtomicU64,
    fg_coalesced_waits: AtomicU64,
    fg_coalesced_hits: AtomicU64,
    fg_coalesced_timeouts: AtomicU64,
    fg_coalesced_fallbacks: AtomicU64,
    fg_coalesced_wait_ns: AtomicU64,
    fg_range_to_whole_promotions: AtomicU64,
    fg_failures: AtomicU64,
    fg_cancellations: AtomicU64,
    integrity_rejections: AtomicU64,
    bg_prefetch_requests: AtomicU64,
    bg_prefetch_bytes: AtomicU64,
    bg_prefetch_packs_completed: AtomicU64,
    bg_prefetch_packs_cancelled: AtomicU64,
    bg_prefetch_packs_failed: AtomicU64,
    bg_prefetch_skipped_active: AtomicU64,
    duplicate_pack_downloads: AtomicU64,
    prefetched_packs_used: AtomicU64,
    prefetched_bytes_used: AtomicU64,
    peak_inflight_downloads: AtomicU64,
    peak_cache_bytes: AtomicU64,
    fg_first_read_ns: AtomicU64,
    fg_read_ops: AtomicU64,
    fg_latency_buckets: [AtomicU64; HISTOGRAM_BUCKETS],
    seen_downloads: Mutex<SeenDownloadWindow>,
}

#[derive(Debug, Default)]
struct SeenDownloadWindow {
    order: VecDeque<u64>,
    set: std::collections::HashSet<u64>,
}

impl SeenDownloadWindow {
    fn record(&mut self, fingerprint: u64) -> bool {
        if self.set.contains(&fingerprint) {
            return true;
        }
        if self.order.len() >= SEEN_PACK_WINDOW {
            if let Some(evicted) = self.order.pop_front() {
                self.set.remove(&evicted);
            }
        }
        self.order.push_back(fingerprint);
        self.set.insert(fingerprint);
        false
    }

    fn clear(&mut self) {
        self.order.clear();
        self.set.clear();
    }
}

impl Default for ReadMetricsRecorder {
    fn default() -> Self {
        Self::new(false)
    }
}

impl ReadMetricsRecorder {
    pub(crate) fn new(enabled: bool) -> Self {
        Self {
            enabled: AtomicBool::new(enabled),
            fg_whole_requests: AtomicU64::new(0),
            fg_whole_bytes: AtomicU64::new(0),
            fg_range_requests: AtomicU64::new(0),
            fg_range_bytes: AtomicU64::new(0),
            fg_cache_hits_whole: AtomicU64::new(0),
            fg_cache_hits_range: AtomicU64::new(0),
            fg_coalesced_waits: AtomicU64::new(0),
            fg_coalesced_hits: AtomicU64::new(0),
            fg_coalesced_timeouts: AtomicU64::new(0),
            fg_coalesced_fallbacks: AtomicU64::new(0),
            fg_coalesced_wait_ns: AtomicU64::new(0),
            fg_range_to_whole_promotions: AtomicU64::new(0),
            fg_failures: AtomicU64::new(0),
            fg_cancellations: AtomicU64::new(0),
            integrity_rejections: AtomicU64::new(0),
            bg_prefetch_requests: AtomicU64::new(0),
            bg_prefetch_bytes: AtomicU64::new(0),
            bg_prefetch_packs_completed: AtomicU64::new(0),
            bg_prefetch_packs_cancelled: AtomicU64::new(0),
            bg_prefetch_packs_failed: AtomicU64::new(0),
            bg_prefetch_skipped_active: AtomicU64::new(0),
            duplicate_pack_downloads: AtomicU64::new(0),
            prefetched_packs_used: AtomicU64::new(0),
            prefetched_bytes_used: AtomicU64::new(0),
            peak_inflight_downloads: AtomicU64::new(0),
            peak_cache_bytes: AtomicU64::new(0),
            fg_first_read_ns: AtomicU64::new(0),
            fg_read_ops: AtomicU64::new(0),
            fg_latency_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
            seen_downloads: Mutex::new(SeenDownloadWindow::default()),
        }
    }

    #[inline]
    pub(crate) fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub(crate) fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Release);
    }

    #[inline]
    pub(crate) fn note_fg_whole(&self, bytes: u64) {
        if self.is_enabled() {
            self.fg_whole_requests.fetch_add(1, Ordering::Relaxed);
            self.fg_whole_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn note_fg_range(&self, bytes: u64) {
        if self.is_enabled() {
            self.fg_range_requests.fetch_add(1, Ordering::Relaxed);
            self.fg_range_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn note_fg_cache_hit_whole(&self) {
        if self.is_enabled() {
            self.fg_cache_hits_whole.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn note_fg_cache_hit_range(&self) {
        if self.is_enabled() {
            self.fg_cache_hits_range.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn note_coalesced_wait_start(&self) {
        if self.is_enabled() {
            self.fg_coalesced_waits.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn note_coalesced_wait_elapsed(&self, waited: Duration) {
        if self.is_enabled() {
            self.fg_coalesced_wait_ns.fetch_add(
                waited.as_nanos().min(u64::MAX as u128) as u64,
                Ordering::Relaxed,
            );
        }
    }

    #[inline]
    pub(crate) fn note_coalesced_hit(&self) {
        if self.is_enabled() {
            self.fg_coalesced_hits.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn note_coalesced_timeout(&self) {
        if self.is_enabled() {
            self.fg_coalesced_timeouts.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn note_coalesced_fallback(&self) {
        if self.is_enabled() {
            self.fg_coalesced_fallbacks.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn note_range_to_whole_promotion(&self) {
        if self.is_enabled() {
            self.fg_range_to_whole_promotions
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn note_fg_failure(&self) {
        if self.is_enabled() {
            self.fg_failures.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn note_fg_cancellation(&self) {
        if self.is_enabled() {
            self.fg_cancellations.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn note_integrity_rejection(&self) {
        if self.is_enabled() {
            self.integrity_rejections.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn note_bg_prefetch_request(&self, bytes: u64) {
        if self.is_enabled() {
            self.bg_prefetch_requests.fetch_add(1, Ordering::Relaxed);
            self.bg_prefetch_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn note_bg_completed(&self) {
        if self.is_enabled() {
            self.bg_prefetch_packs_completed
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn note_bg_cancelled(&self) {
        if self.is_enabled() {
            self.bg_prefetch_packs_cancelled
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn note_bg_failed(&self) {
        if self.is_enabled() {
            self.bg_prefetch_packs_failed.fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn note_bg_skipped_active(&self) {
        if self.is_enabled() {
            self.bg_prefetch_skipped_active
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn note_prefetched_pack_used(&self, bytes: u64) {
        if self.is_enabled() {
            self.prefetched_packs_used.fetch_add(1, Ordering::Relaxed);
            self.prefetched_bytes_used.fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn record_download_fingerprint(&self, digest: &[u8; 32]) {
        if !self.is_enabled() {
            return;
        }
        let fp = u64::from_le_bytes(digest[..8].try_into().unwrap_or([0; 8]));
        if let Ok(mut seen) = self.seen_downloads.lock() {
            if seen.record(fp) {
                self.duplicate_pack_downloads.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    #[inline]
    pub(crate) fn note_inflight_count(&self, count: u64) {
        if self.is_enabled() {
            self.peak_inflight_downloads
                .fetch_max(count, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn note_cache_bytes(&self, bytes: u64) {
        if self.is_enabled() {
            self.peak_cache_bytes.fetch_max(bytes, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn record_fg_latency(&self, elapsed: Duration) {
        if !self.is_enabled() {
            return;
        }
        let ns = elapsed.as_nanos().min(u64::MAX as u128).max(1) as u64;
        let _ = self
            .fg_first_read_ns
            .compare_exchange(0, ns, Ordering::Relaxed, Ordering::Relaxed);
        self.fg_read_ops.fetch_add(1, Ordering::Relaxed);
        let bucket = BUCKET_BOUNDS_NS
            .partition_point(|&bound| ns > bound)
            .min(HISTOGRAM_BUCKETS - 1);
        self.fg_latency_buckets[bucket].fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn snapshot(&self) -> CloudflareReadMetrics {
        let mut buckets = [0u64; HISTOGRAM_BUCKETS];
        for (dst, src) in buckets.iter_mut().zip(&self.fg_latency_buckets) {
            *dst = src.load(Ordering::Relaxed);
        }
        CloudflareReadMetrics {
            enabled: self.is_enabled(),
            fg_whole_requests: self.fg_whole_requests.load(Ordering::Relaxed),
            fg_whole_bytes: self.fg_whole_bytes.load(Ordering::Relaxed),
            fg_range_requests: self.fg_range_requests.load(Ordering::Relaxed),
            fg_range_bytes: self.fg_range_bytes.load(Ordering::Relaxed),
            fg_cache_hits_whole: self.fg_cache_hits_whole.load(Ordering::Relaxed),
            fg_cache_hits_range: self.fg_cache_hits_range.load(Ordering::Relaxed),
            fg_coalesced_waits: self.fg_coalesced_waits.load(Ordering::Relaxed),
            fg_coalesced_hits: self.fg_coalesced_hits.load(Ordering::Relaxed),
            fg_coalesced_timeouts: self.fg_coalesced_timeouts.load(Ordering::Relaxed),
            fg_coalesced_fallbacks: self.fg_coalesced_fallbacks.load(Ordering::Relaxed),
            fg_coalesced_wait_ns: self.fg_coalesced_wait_ns.load(Ordering::Relaxed),
            fg_range_to_whole_promotions: self.fg_range_to_whole_promotions.load(Ordering::Relaxed),
            fg_failures: self.fg_failures.load(Ordering::Relaxed),
            fg_cancellations: self.fg_cancellations.load(Ordering::Relaxed),
            integrity_rejections: self.integrity_rejections.load(Ordering::Relaxed),
            bg_prefetch_requests: self.bg_prefetch_requests.load(Ordering::Relaxed),
            bg_prefetch_bytes: self.bg_prefetch_bytes.load(Ordering::Relaxed),
            bg_prefetch_packs_completed: self.bg_prefetch_packs_completed.load(Ordering::Relaxed),
            bg_prefetch_packs_cancelled: self.bg_prefetch_packs_cancelled.load(Ordering::Relaxed),
            bg_prefetch_packs_failed: self.bg_prefetch_packs_failed.load(Ordering::Relaxed),
            bg_prefetch_skipped_active: self.bg_prefetch_skipped_active.load(Ordering::Relaxed),
            duplicate_pack_downloads: self.duplicate_pack_downloads.load(Ordering::Relaxed),
            prefetched_packs_used: self.prefetched_packs_used.load(Ordering::Relaxed),
            prefetched_bytes_used: self.prefetched_bytes_used.load(Ordering::Relaxed),
            peak_inflight_downloads: self.peak_inflight_downloads.load(Ordering::Relaxed),
            peak_cache_bytes: self.peak_cache_bytes.load(Ordering::Relaxed),
            fg_first_read_ns: self.fg_first_read_ns.load(Ordering::Relaxed),
            fg_read_ops: self.fg_read_ops.load(Ordering::Relaxed),
            fg_latency_buckets: buckets,
        }
    }

    pub(crate) fn reset(&self) {
        self.fg_whole_requests.store(0, Ordering::Relaxed);
        self.fg_whole_bytes.store(0, Ordering::Relaxed);
        self.fg_range_requests.store(0, Ordering::Relaxed);
        self.fg_range_bytes.store(0, Ordering::Relaxed);
        self.fg_cache_hits_whole.store(0, Ordering::Relaxed);
        self.fg_cache_hits_range.store(0, Ordering::Relaxed);
        self.fg_coalesced_waits.store(0, Ordering::Relaxed);
        self.fg_coalesced_hits.store(0, Ordering::Relaxed);
        self.fg_coalesced_timeouts.store(0, Ordering::Relaxed);
        self.fg_coalesced_fallbacks.store(0, Ordering::Relaxed);
        self.fg_coalesced_wait_ns.store(0, Ordering::Relaxed);
        self.fg_range_to_whole_promotions.store(0, Ordering::Relaxed);
        self.fg_failures.store(0, Ordering::Relaxed);
        self.fg_cancellations.store(0, Ordering::Relaxed);
        self.integrity_rejections.store(0, Ordering::Relaxed);
        self.bg_prefetch_requests.store(0, Ordering::Relaxed);
        self.bg_prefetch_bytes.store(0, Ordering::Relaxed);
        self.bg_prefetch_packs_completed.store(0, Ordering::Relaxed);
        self.bg_prefetch_packs_cancelled.store(0, Ordering::Relaxed);
        self.bg_prefetch_packs_failed.store(0, Ordering::Relaxed);
        self.bg_prefetch_skipped_active.store(0, Ordering::Relaxed);
        self.duplicate_pack_downloads.store(0, Ordering::Relaxed);
        self.prefetched_packs_used.store(0, Ordering::Relaxed);
        self.prefetched_bytes_used.store(0, Ordering::Relaxed);
        self.peak_inflight_downloads.store(0, Ordering::Relaxed);
        self.peak_cache_bytes.store(0, Ordering::Relaxed);
        self.fg_first_read_ns.store(0, Ordering::Relaxed);
        self.fg_read_ops.store(0, Ordering::Relaxed);
        for b in &self.fg_latency_buckets {
            b.store(0, Ordering::Relaxed);
        }
        if let Ok(mut seen) = self.seen_downloads.lock() {
            seen.clear();
        }
    }
}
