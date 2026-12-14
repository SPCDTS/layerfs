//! Lock-free atomic & bounded-window recorder for [`super::read_metrics::CloudflareReadMetrics`].

use super::{
    CloudflareReadMetrics, PackCacheMetricsSnapshot, BUCKET_BOUNDS_NS, HISTOGRAM_BUCKETS,
    SEEN_PACK_WINDOW,
};
use crate::s3::S3MetricsSnapshot;
use layerfs_telemetry::histogram::AtomicLatencyHistogram;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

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

/// Internal lock-free + bounded-window recorder owned by [`super::objects::CloudflareStorage`].
pub(crate) struct ReadMetricsRecorder {
    enabled: AtomicBool,
    started_at: Mutex<Instant>,
    fg_whole_requests: AtomicU64,
    fg_whole_bytes: AtomicU64,
    fg_whole_retries: AtomicU64,
    fg_whole_failures: AtomicU64,
    fg_whole_latency: AtomicLatencyHistogram,
    fg_range_requests: AtomicU64,
    fg_range_bytes: AtomicU64,
    fg_range_retries: AtomicU64,
    fg_range_failures: AtomicU64,
    fg_range_latency: AtomicLatencyHistogram,
    fg_put_requests: AtomicU64,
    fg_put_bytes_tx: AtomicU64,
    fg_put_retries: AtomicU64,
    fg_put_failures: AtomicU64,
    fg_put_latency: AtomicLatencyHistogram,
    fg_cache_hits_whole: AtomicU64,
    fg_cache_hits_range: AtomicU64,
    fg_coalesced_waits: AtomicU64,
    fg_coalesced_hits: AtomicU64,
    fg_coalesced_timeouts: AtomicU64,
    fg_coalesced_fallbacks: AtomicU64,
    fg_coalesced_wait_ns: AtomicU64,
    fg_coalesced_wait_latency: AtomicLatencyHistogram,
    fg_range_to_whole_promotions: AtomicU64,
    fg_fd_invalidation_fallbacks: AtomicU64,
    fg_failures: AtomicU64,
    fg_cancellations: AtomicU64,
    integrity_rejections: AtomicU64,
    bg_prefetch_requests: AtomicU64,
    bg_prefetch_bytes: AtomicU64,
    bg_prefetch_packs_completed: AtomicU64,
    bg_prefetch_packs_cancelled: AtomicU64,
    bg_prefetch_packs_failed: AtomicU64,
    bg_prefetch_skipped_active: AtomicU64,
    bg_prefetch_latency: AtomicLatencyHistogram,
    duplicate_pack_downloads: AtomicU64,
    concurrent_dup_fg_fg: AtomicU64,
    concurrent_dup_fg_prefetch: AtomicU64,
    prefetched_packs_used: AtomicU64,
    prefetched_bytes_used: AtomicU64,
    catalog_directory_hits: AtomicU64,
    catalog_directory_bytes: AtomicU64,
    local_catalog_reads: AtomicU64,
    local_catalog_latency: AtomicLatencyHistogram,
    pub(crate) do_requests: AtomicU64,
    pub(crate) do_bytes_tx: AtomicU64,
    pub(crate) do_bytes_rx: AtomicU64,
    pub(crate) do_retries: AtomicU64,
    pub(crate) do_failures: AtomicU64,
    pub(crate) do_latency: AtomicLatencyHistogram,
    peak_inflight_downloads: AtomicU64,
    peak_cache_bytes: AtomicU64,
    fg_first_read_ns: AtomicU64,
    fg_read_ops: AtomicU64,
    fg_latency_buckets: [AtomicU64; HISTOGRAM_BUCKETS],
    seen_downloads: Mutex<SeenDownloadWindow>,
}

impl std::fmt::Debug for ReadMetricsRecorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadMetricsRecorder")
            .field("enabled", &self.is_enabled())
            .finish_non_exhaustive()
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
            started_at: Mutex::new(Instant::now()),
            fg_whole_requests: AtomicU64::new(0),
            fg_whole_bytes: AtomicU64::new(0),
            fg_whole_retries: AtomicU64::new(0),
            fg_whole_failures: AtomicU64::new(0),
            fg_whole_latency: AtomicLatencyHistogram::new(),
            fg_range_requests: AtomicU64::new(0),
            fg_range_bytes: AtomicU64::new(0),
            fg_range_retries: AtomicU64::new(0),
            fg_range_failures: AtomicU64::new(0),
            fg_range_latency: AtomicLatencyHistogram::new(),
            fg_put_requests: AtomicU64::new(0),
            fg_put_bytes_tx: AtomicU64::new(0),
            fg_put_retries: AtomicU64::new(0),
            fg_put_failures: AtomicU64::new(0),
            fg_put_latency: AtomicLatencyHistogram::new(),
            fg_cache_hits_whole: AtomicU64::new(0),
            fg_cache_hits_range: AtomicU64::new(0),
            fg_coalesced_waits: AtomicU64::new(0),
            fg_coalesced_hits: AtomicU64::new(0),
            fg_coalesced_timeouts: AtomicU64::new(0),
            fg_coalesced_fallbacks: AtomicU64::new(0),
            fg_coalesced_wait_ns: AtomicU64::new(0),
            fg_coalesced_wait_latency: AtomicLatencyHistogram::new(),
            fg_range_to_whole_promotions: AtomicU64::new(0),
            fg_fd_invalidation_fallbacks: AtomicU64::new(0),
            fg_failures: AtomicU64::new(0),
            fg_cancellations: AtomicU64::new(0),
            integrity_rejections: AtomicU64::new(0),
            bg_prefetch_requests: AtomicU64::new(0),
            bg_prefetch_bytes: AtomicU64::new(0),
            bg_prefetch_packs_completed: AtomicU64::new(0),
            bg_prefetch_packs_cancelled: AtomicU64::new(0),
            bg_prefetch_packs_failed: AtomicU64::new(0),
            bg_prefetch_skipped_active: AtomicU64::new(0),
            bg_prefetch_latency: AtomicLatencyHistogram::new(),
            duplicate_pack_downloads: AtomicU64::new(0),
            concurrent_dup_fg_fg: AtomicU64::new(0),
            concurrent_dup_fg_prefetch: AtomicU64::new(0),
            prefetched_packs_used: AtomicU64::new(0),
            prefetched_bytes_used: AtomicU64::new(0),
            catalog_directory_hits: AtomicU64::new(0),
            catalog_directory_bytes: AtomicU64::new(0),
            local_catalog_reads: AtomicU64::new(0),
            local_catalog_latency: AtomicLatencyHistogram::new(),
            do_requests: AtomicU64::new(0),
            do_bytes_tx: AtomicU64::new(0),
            do_bytes_rx: AtomicU64::new(0),
            do_retries: AtomicU64::new(0),
            do_failures: AtomicU64::new(0),
            do_latency: AtomicLatencyHistogram::new(),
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
    pub(crate) fn note_fg_whole_latency(&self, elapsed: Duration, failed: bool) {
        if self.is_enabled() {
            self.fg_whole_latency.record_duration(elapsed);
            if failed {
                self.fg_whole_failures.fetch_add(1, Ordering::Relaxed);
            }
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
    pub(crate) fn note_fg_range_latency(&self, elapsed: Duration, failed: bool) {
        if self.is_enabled() {
            self.fg_range_latency.record_duration(elapsed);
            if failed {
                self.fg_range_failures.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    #[inline]
    pub(crate) fn note_fg_put(&self, bytes_tx: u64, elapsed: Duration, failed: bool) {
        if self.is_enabled() {
            self.fg_put_requests.fetch_add(1, Ordering::Relaxed);
            self.fg_put_latency.record_duration(elapsed);
            if failed {
                self.fg_put_failures.fetch_add(1, Ordering::Relaxed);
            } else {
                self.fg_put_bytes_tx.fetch_add(bytes_tx, Ordering::Relaxed);
            }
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
            self.fg_coalesced_wait_latency.record_duration(waited);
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
    pub(crate) fn note_fd_invalidation_fallback(&self) {
        if self.is_enabled() {
            self.fg_fd_invalidation_fallbacks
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
    pub(crate) fn note_bg_prefetch_latency(&self, elapsed: Duration) {
        if self.is_enabled() {
            self.bg_prefetch_latency.record_duration(elapsed);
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
            self.bg_prefetch_packs_failed
                .fetch_add(1, Ordering::Relaxed);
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
            self.prefetched_bytes_used
                .fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn note_catalog_directory_hit(&self, bytes: u64) {
        if self.is_enabled() {
            self.catalog_directory_hits.fetch_add(1, Ordering::Relaxed);
            self.catalog_directory_bytes
                .fetch_add(bytes, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn note_local_catalog_read(&self, elapsed: Duration) {
        if self.is_enabled() {
            self.local_catalog_reads.fetch_add(1, Ordering::Relaxed);
            self.local_catalog_latency.record_duration(elapsed);
        }
    }

    #[inline]
    pub(crate) fn note_concurrent_duplicate(&self, with_prefetch: bool) {
        if self.is_enabled() {
            if with_prefetch {
                self.concurrent_dup_fg_prefetch
                    .fetch_add(1, Ordering::Relaxed);
            } else {
                self.concurrent_dup_fg_fg.fetch_add(1, Ordering::Relaxed);
            }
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
                self.duplicate_pack_downloads
                    .fetch_add(1, Ordering::Relaxed);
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

    pub(crate) fn snapshot_with(
        &self,
        cache: PackCacheMetricsSnapshot,
        s3: S3MetricsSnapshot,
    ) -> CloudflareReadMetrics {
        let enabled = self.is_enabled();
        let window_elapsed_ns = if enabled {
            self.started_at
                .lock()
                .map_or(0, |t| t.elapsed().as_nanos().min(u64::MAX as u128) as u64)
        } else {
            0
        };
        let mut buckets = [0u64; HISTOGRAM_BUCKETS];
        for (dst, src) in buckets.iter_mut().zip(&self.fg_latency_buckets) {
            *dst = src.load(Ordering::Relaxed);
        }
        CloudflareReadMetrics {
            enabled,
            window_elapsed_ns,
            fg_whole_requests: self.fg_whole_requests.load(Ordering::Relaxed),
            fg_whole_bytes: self.fg_whole_bytes.load(Ordering::Relaxed),
            fg_whole_retries: self.fg_whole_retries.load(Ordering::Relaxed),
            fg_whole_failures: self.fg_whole_failures.load(Ordering::Relaxed),
            fg_whole_latency: self.fg_whole_latency.snapshot(),
            fg_range_requests: self.fg_range_requests.load(Ordering::Relaxed),
            fg_range_bytes: self.fg_range_bytes.load(Ordering::Relaxed),
            fg_range_retries: self.fg_range_retries.load(Ordering::Relaxed),
            fg_range_failures: self.fg_range_failures.load(Ordering::Relaxed),
            fg_range_latency: self.fg_range_latency.snapshot(),
            fg_put_requests: self.fg_put_requests.load(Ordering::Relaxed),
            fg_put_bytes_tx: self.fg_put_bytes_tx.load(Ordering::Relaxed),
            fg_put_retries: self.fg_put_retries.load(Ordering::Relaxed),
            fg_put_failures: self.fg_put_failures.load(Ordering::Relaxed),
            fg_put_latency: self.fg_put_latency.snapshot(),
            fg_cache_hits_whole: self.fg_cache_hits_whole.load(Ordering::Relaxed),
            fg_cache_hits_range: self.fg_cache_hits_range.load(Ordering::Relaxed),
            fg_coalesced_waits: self.fg_coalesced_waits.load(Ordering::Relaxed),
            fg_coalesced_hits: self.fg_coalesced_hits.load(Ordering::Relaxed),
            fg_coalesced_timeouts: self.fg_coalesced_timeouts.load(Ordering::Relaxed),
            fg_coalesced_fallbacks: self.fg_coalesced_fallbacks.load(Ordering::Relaxed),
            fg_coalesced_wait_ns: self.fg_coalesced_wait_ns.load(Ordering::Relaxed),
            fg_coalesced_wait_latency: self.fg_coalesced_wait_latency.snapshot(),
            fg_range_to_whole_promotions: self.fg_range_to_whole_promotions.load(Ordering::Relaxed),
            fg_fd_invalidation_fallbacks: self.fg_fd_invalidation_fallbacks.load(Ordering::Relaxed),
            fg_failures: self.fg_failures.load(Ordering::Relaxed),
            fg_cancellations: self.fg_cancellations.load(Ordering::Relaxed),
            integrity_rejections: self.integrity_rejections.load(Ordering::Relaxed),
            bg_prefetch_requests: self.bg_prefetch_requests.load(Ordering::Relaxed),
            bg_prefetch_bytes: self.bg_prefetch_bytes.load(Ordering::Relaxed),
            bg_prefetch_packs_completed: self.bg_prefetch_packs_completed.load(Ordering::Relaxed),
            bg_prefetch_packs_cancelled: self.bg_prefetch_packs_cancelled.load(Ordering::Relaxed),
            bg_prefetch_packs_failed: self.bg_prefetch_packs_failed.load(Ordering::Relaxed),
            bg_prefetch_skipped_active: self.bg_prefetch_skipped_active.load(Ordering::Relaxed),
            bg_prefetch_latency: self.bg_prefetch_latency.snapshot(),
            duplicate_pack_downloads: self.duplicate_pack_downloads.load(Ordering::Relaxed),
            concurrent_dup_fg_fg: self.concurrent_dup_fg_fg.load(Ordering::Relaxed),
            concurrent_dup_fg_prefetch: self.concurrent_dup_fg_prefetch.load(Ordering::Relaxed),
            prefetched_packs_used: self.prefetched_packs_used.load(Ordering::Relaxed),
            prefetched_bytes_used: self.prefetched_bytes_used.load(Ordering::Relaxed),
            catalog_directory_hits: self.catalog_directory_hits.load(Ordering::Relaxed),
            catalog_directory_bytes: self.catalog_directory_bytes.load(Ordering::Relaxed),
            local_catalog_reads: self.local_catalog_reads.load(Ordering::Relaxed),
            local_catalog_latency: self.local_catalog_latency.snapshot(),
            do_requests: self.do_requests.load(Ordering::Relaxed),
            do_bytes_tx: self.do_bytes_tx.load(Ordering::Relaxed),
            do_bytes_rx: self.do_bytes_rx.load(Ordering::Relaxed),
            do_retries: self.do_retries.load(Ordering::Relaxed),
            do_failures: self.do_failures.load(Ordering::Relaxed),
            do_latency: self.do_latency.snapshot(),
            peak_inflight_downloads: self.peak_inflight_downloads.load(Ordering::Relaxed),
            peak_cache_bytes: self.peak_cache_bytes.load(Ordering::Relaxed),
            fg_first_read_ns: self.fg_first_read_ns.load(Ordering::Relaxed),
            fg_read_ops: self.fg_read_ops.load(Ordering::Relaxed),
            fg_latency_buckets: buckets,
            cache,
            s3,
        }
    }

    pub(crate) fn reset(&self) {
        if let Ok(mut t) = self.started_at.lock() {
            *t = Instant::now();
        }
        for c in [
            &self.fg_whole_requests,
            &self.fg_whole_bytes,
            &self.fg_whole_retries,
            &self.fg_whole_failures,
            &self.fg_range_requests,
            &self.fg_range_bytes,
            &self.fg_range_retries,
            &self.fg_range_failures,
            &self.fg_put_requests,
            &self.fg_put_bytes_tx,
            &self.fg_put_retries,
            &self.fg_put_failures,
            &self.fg_cache_hits_whole,
            &self.fg_cache_hits_range,
            &self.fg_coalesced_waits,
            &self.fg_coalesced_hits,
            &self.fg_coalesced_timeouts,
            &self.fg_coalesced_fallbacks,
            &self.fg_coalesced_wait_ns,
            &self.fg_range_to_whole_promotions,
            &self.fg_fd_invalidation_fallbacks,
            &self.fg_failures,
            &self.fg_cancellations,
            &self.integrity_rejections,
            &self.bg_prefetch_requests,
            &self.bg_prefetch_bytes,
            &self.bg_prefetch_packs_completed,
            &self.bg_prefetch_packs_cancelled,
            &self.bg_prefetch_packs_failed,
            &self.bg_prefetch_skipped_active,
            &self.duplicate_pack_downloads,
            &self.concurrent_dup_fg_fg,
            &self.concurrent_dup_fg_prefetch,
            &self.prefetched_packs_used,
            &self.prefetched_bytes_used,
            &self.catalog_directory_hits,
            &self.catalog_directory_bytes,
            &self.local_catalog_reads,
            &self.do_requests,
            &self.do_bytes_tx,
            &self.do_bytes_rx,
            &self.do_retries,
            &self.do_failures,
            &self.peak_inflight_downloads,
            &self.peak_cache_bytes,
            &self.fg_first_read_ns,
            &self.fg_read_ops,
        ] {
            c.store(0, Ordering::Relaxed);
        }
        for h in [
            &self.fg_whole_latency,
            &self.fg_range_latency,
            &self.fg_put_latency,
            &self.fg_coalesced_wait_latency,
            &self.bg_prefetch_latency,
            &self.local_catalog_latency,
            &self.do_latency,
        ] {
            h.reset();
        }
        for b in &self.fg_latency_buckets {
            b.store(0, Ordering::Relaxed);
        }
        if let Ok(mut seen) = self.seen_downloads.lock() {
            seen.clear();
        }
    }
}
