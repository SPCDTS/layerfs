//! Bounded, toggleable read and prefetch diagnostics for [`super::objects::CloudflareStorage`].
//!
//! Observation window & async work attribution:
//! - **Session window (`WINDOW_MODEL = "session_and_shared_pack_cache"`)**:
//!   starts when [`super::objects::CloudflareStorage`] is opened (or at the last
//!   `reset_read_metrics()`), and closes on `close()` / drop (which joins
//!   background prefetch and lease threads).
//! - **Shared `PackCache` window**: when `OpenedStore` shares one `PackCache`
//!   across writer + readers, cache hits/misses, evictions, and prefetched byte
//!   attribution (`cache`) are scoped to that `PackCache` instance and read once
//!   during aggregation (never double-counted across readers).
//! - **Async work attribution (`ASYNC_ATTRIBUTION = "background_prefetch_isolated_per_handle"`)**:
//!   background closure prefetch runs on `layerfs-cf-prefetch*` threads and
//!   records requests, bytes, failures, and latencies under `bg_prefetch_*`.
//! - **Privacy**: snapshots contain only aggregate counts, byte totals, and
//!   latency distributions — never paths, pack IDs/digests, URLs, or credentials.

pub use super::pack_attribution::PackCacheMetricsSnapshot;
use crate::s3::S3MetricsSnapshot;
use layerfs_telemetry::histogram::LatencySnapshot;

#[path = "read_metrics_recorder.rs"]
mod recorder;
pub(crate) use recorder::ReadMetricsRecorder;

pub(super) const HISTOGRAM_BUCKETS: usize = 24;
pub(super) const SEEN_PACK_WINDOW: usize = 4096;

/// Reads `LAYERFS_CLOUDFLARE_METRICS` (`1`/`true`/`on`/`yes` enables diagnostics).
pub fn cloudflare_metrics_env() -> bool {
    std::env::var("LAYERFS_CLOUDFLARE_METRICS")
        .ok()
        .is_some_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "on" | "yes"
            )
        })
}

/// Upper bounds in nanoseconds for the 24-bucket logarithmic latency histogram.
pub(super) const BUCKET_BOUNDS_NS: [u64; HISTOGRAM_BUCKETS - 1] = [
    100_000,        // 100 us
    250_000,        // 250 us
    500_000,        // 500 us
    1_000_000,      // 1 ms
    2_000_000,      // 2 ms
    5_000_000,      // 5 ms
    10_000_000,     // 10 ms
    15_000_000,     // 15 ms
    25_000_000,     // 25 ms
    40_000_000,     // 40 ms
    60_000_000,     // 60 ms
    100_000_000,    // 100 ms
    150_000_000,    // 150 ms
    250_000_000,    // 250 ms
    500_000_000,    // 500 ms
    1_000_000_000,  // 1 s
    2_000_000_000,  // 2 s
    4_000_000_000,  // 4 s
    8_000_000_000,  // 8 s
    12_000_000_000, // 12 s
    16_000_000_000, // 16 s
    24_000_000_000, // 24 s
    30_000_000_000, // 30 s
];

/// Unified snapshot of bounded Cloudflare read, cache, Range, DO, S3, and prefetch diagnostics.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CloudflareReadMetrics {
    /// Whether detailed read diagnostics were enabled when this snapshot was taken.
    pub enabled: bool,
    /// Nanoseconds elapsed in this observation window.
    pub window_elapsed_ns: u64,
    /// Foreground whole-pack R2 GET requests issued.
    pub fg_whole_requests: u64,
    /// Foreground whole-pack R2 bytes downloaded.
    pub fg_whole_bytes: u64,
    /// Foreground whole-pack automatic retries (zero under the one-attempt rule).
    pub fg_whole_retries: u64,
    /// Foreground whole-pack R2 read failures.
    pub fg_whole_failures: u64,
    /// Foreground whole-pack fetch latency distribution.
    pub fg_whole_latency: LatencySnapshot,
    /// Foreground ranged R2 GET requests issued.
    pub fg_range_requests: u64,
    /// Foreground ranged R2 bytes downloaded.
    pub fg_range_bytes: u64,
    /// Foreground range automatic retries (zero under the one-attempt rule).
    pub fg_range_retries: u64,
    /// Foreground range R2 read failures.
    pub fg_range_failures: u64,
    /// Foreground range fetch latency distribution.
    pub fg_range_latency: LatencySnapshot,
    /// Foreground whole-pack R2 PUT requests issued.
    pub fg_put_requests: u64,
    /// Foreground whole-pack R2 PUT bytes transmitted.
    pub fg_put_bytes_tx: u64,
    /// Foreground R2 PUT automatic retries (zero under the one-attempt rule).
    pub fg_put_retries: u64,
    /// Foreground R2 PUT failures.
    pub fg_put_failures: u64,
    /// Foreground R2 PUT latency distribution.
    pub fg_put_latency: LatencySnapshot,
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
    /// Wait latency distribution for coalesced foreground reads.
    pub fg_coalesced_wait_latency: LatencySnapshot,
    /// Times an adaptive policy promoted a range request or hot pack to whole-pack cache.
    pub fg_range_to_whole_promotions: u64,
    /// Scoped open-FD read fallbacks to R2 Range GET after invalidation.
    pub fg_fd_invalidation_fallbacks: u64,
    /// Foreground R2 read failures (whole + range total).
    pub fg_failures: u64,
    /// Foreground R2 read cancellations (e.g., unmount/close abort).
    pub fg_cancellations: u64,
    /// Length or SHA-256 integrity rejections across foreground and background downloads.
    pub integrity_rejections: u64,
    /// Background prefetch R2 GET requests actually issued.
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
    /// Background prefetch download latency distribution.
    pub bg_prefetch_latency: LatencySnapshot,
    /// Pack downloads targeting a digest already downloaded or concurrently in flight.
    pub duplicate_pack_downloads: u64,
    /// Concurrent duplicate downloads where both active flights were foreground.
    pub concurrent_dup_fg_fg: u64,
    /// Concurrent duplicate downloads between foreground and background prefetch.
    pub concurrent_dup_fg_prefetch: u64,
    /// Number of prefetched packs subsequently read by at least one foreground operation.
    pub prefetched_packs_used: u64,
    /// Bytes of prefetched packs subsequently read by at least one foreground operation.
    pub prefetched_bytes_used: u64,
    /// Prefix directory slices served from local `catalog.sqlite` without R2 I/O.
    pub catalog_directory_hits: u64,
    /// Prefix directory bytes served from local `catalog.sqlite`.
    pub catalog_directory_bytes: u64,
    /// Local SQLite catalog queries executed for pack/chain metadata.
    pub local_catalog_reads: u64,
    /// Local SQLite catalog metadata query latency distribution.
    pub local_catalog_latency: LatencySnapshot,
    /// Durable Object HTTP RPC requests attempted.
    pub do_requests: u64,
    /// Durable Object HTTP request body bytes submitted.
    pub do_bytes_tx: u64,
    /// Durable Object HTTP reply body bytes received.
    pub do_bytes_rx: u64,
    /// Durable Object automatic retries (zero under the one-attempt rule).
    pub do_retries: u64,
    /// Durable Object RPC failures.
    pub do_failures: u64,
    /// Durable Object HTTP RPC latency distribution.
    pub do_latency: LatencySnapshot,
    /// Peak concurrent in-flight pack downloads observed.
    pub peak_inflight_downloads: u64,
    /// Peak `PackCache` disk usage observed in bytes.
    pub peak_cache_bytes: u64,
    /// Latency in nanoseconds of the first completed foreground R2/cache read op.
    pub fg_first_read_ns: u64,
    /// Total foreground read operations recorded in the 24-bucket latency histogram.
    pub fg_read_ops: u64,
    /// Bounded 24-bucket latency histogram counts for foreground read ops.
    pub fg_latency_buckets: [u64; HISTOGRAM_BUCKETS],
    /// Bounded shared `PackCache` hit/miss and prefetched byte attribution.
    pub cache: PackCacheMetricsSnapshot,
    /// Aggregate S3 HTTP/1.1 transport counters for reconciliation.
    pub s3: S3MetricsSnapshot,
}

impl CloudflareReadMetrics {
    /// Observation window scope description.
    pub const WINDOW_MODEL: &'static str = "session_and_shared_pack_cache";
    /// Async work attribution description.
    pub const ASYNC_ATTRIBUTION: &'static str = "background_prefetch_isolated_per_handle";

    /// Estimates a percentile (e.g. `0.50` for P50, `0.95` for P95) in milliseconds
    /// from the bounded 24-bucket foreground latency histogram.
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
                let ns = BUCKET_BOUNDS_NS.get(idx).copied().unwrap_or(30_000_000_000);
                return ns as f64 / 1_000_000.0;
            }
        }
        30_000.0
    }

    /// Total R2 GET requests (`fg_whole + fg_range + bg_prefetch`) for HTTP reconciliation.
    pub fn total_r2_get_requests(&self) -> u64 {
        self.fg_whole_requests
            .saturating_add(self.fg_range_requests)
            .saturating_add(self.bg_prefetch_requests)
    }

    /// Total R2 requests (`GET` + `PUT`) attempted by this session.
    pub fn total_r2_requests(&self) -> u64 {
        self.total_r2_get_requests()
            .saturating_add(self.fg_put_requests)
    }

    /// Total R2 GET bytes downloaded across foreground whole, range, and prefetch.
    pub fn total_r2_bytes_rx(&self) -> u64 {
        self.fg_whole_bytes
            .saturating_add(self.fg_range_bytes)
            .saturating_add(self.bg_prefetch_bytes)
    }

    /// Accumulates per-session transport/operation counters from `other` into `self`
    /// without double-counting the shared `PackCache` (`self.cache`).
    pub fn accumulate_session(&mut self, other: &Self) {
        self.enabled |= other.enabled;
        self.window_elapsed_ns = self.window_elapsed_ns.max(other.window_elapsed_ns);
        self.fg_whole_requests = self
            .fg_whole_requests
            .saturating_add(other.fg_whole_requests);
        self.fg_whole_bytes = self.fg_whole_bytes.saturating_add(other.fg_whole_bytes);
        self.fg_whole_retries = self.fg_whole_retries.saturating_add(other.fg_whole_retries);
        self.fg_whole_failures = self
            .fg_whole_failures
            .saturating_add(other.fg_whole_failures);
        self.fg_whole_latency.accumulate(&other.fg_whole_latency);
        self.fg_range_requests = self
            .fg_range_requests
            .saturating_add(other.fg_range_requests);
        self.fg_range_bytes = self.fg_range_bytes.saturating_add(other.fg_range_bytes);
        self.fg_range_retries = self.fg_range_retries.saturating_add(other.fg_range_retries);
        self.fg_range_failures = self
            .fg_range_failures
            .saturating_add(other.fg_range_failures);
        self.fg_range_latency.accumulate(&other.fg_range_latency);
        self.fg_put_requests = self.fg_put_requests.saturating_add(other.fg_put_requests);
        self.fg_put_bytes_tx = self.fg_put_bytes_tx.saturating_add(other.fg_put_bytes_tx);
        self.fg_put_retries = self.fg_put_retries.saturating_add(other.fg_put_retries);
        self.fg_put_failures = self.fg_put_failures.saturating_add(other.fg_put_failures);
        self.fg_put_latency.accumulate(&other.fg_put_latency);
        self.fg_cache_hits_whole = self
            .fg_cache_hits_whole
            .saturating_add(other.fg_cache_hits_whole);
        self.fg_cache_hits_range = self
            .fg_cache_hits_range
            .saturating_add(other.fg_cache_hits_range);
        self.fg_coalesced_waits = self
            .fg_coalesced_waits
            .saturating_add(other.fg_coalesced_waits);
        self.fg_coalesced_hits = self
            .fg_coalesced_hits
            .saturating_add(other.fg_coalesced_hits);
        self.fg_coalesced_timeouts = self
            .fg_coalesced_timeouts
            .saturating_add(other.fg_coalesced_timeouts);
        self.fg_coalesced_fallbacks = self
            .fg_coalesced_fallbacks
            .saturating_add(other.fg_coalesced_fallbacks);
        self.fg_coalesced_wait_ns = self
            .fg_coalesced_wait_ns
            .saturating_add(other.fg_coalesced_wait_ns);
        self.fg_coalesced_wait_latency
            .accumulate(&other.fg_coalesced_wait_latency);
        self.fg_range_to_whole_promotions = self
            .fg_range_to_whole_promotions
            .saturating_add(other.fg_range_to_whole_promotions);
        self.fg_fd_invalidation_fallbacks = self
            .fg_fd_invalidation_fallbacks
            .saturating_add(other.fg_fd_invalidation_fallbacks);
        self.fg_failures = self.fg_failures.saturating_add(other.fg_failures);
        self.fg_cancellations = self.fg_cancellations.saturating_add(other.fg_cancellations);
        self.integrity_rejections = self
            .integrity_rejections
            .saturating_add(other.integrity_rejections);
        self.bg_prefetch_requests = self
            .bg_prefetch_requests
            .saturating_add(other.bg_prefetch_requests);
        self.bg_prefetch_bytes = self
            .bg_prefetch_bytes
            .saturating_add(other.bg_prefetch_bytes);
        self.bg_prefetch_packs_completed = self
            .bg_prefetch_packs_completed
            .saturating_add(other.bg_prefetch_packs_completed);
        self.bg_prefetch_packs_cancelled = self
            .bg_prefetch_packs_cancelled
            .saturating_add(other.bg_prefetch_packs_cancelled);
        self.bg_prefetch_packs_failed = self
            .bg_prefetch_packs_failed
            .saturating_add(other.bg_prefetch_packs_failed);
        self.bg_prefetch_skipped_active = self
            .bg_prefetch_skipped_active
            .saturating_add(other.bg_prefetch_skipped_active);
        self.bg_prefetch_latency
            .accumulate(&other.bg_prefetch_latency);
        self.duplicate_pack_downloads = self
            .duplicate_pack_downloads
            .saturating_add(other.duplicate_pack_downloads);
        self.concurrent_dup_fg_fg = self
            .concurrent_dup_fg_fg
            .saturating_add(other.concurrent_dup_fg_fg);
        self.concurrent_dup_fg_prefetch = self
            .concurrent_dup_fg_prefetch
            .saturating_add(other.concurrent_dup_fg_prefetch);
        self.prefetched_packs_used = self
            .prefetched_packs_used
            .saturating_add(other.prefetched_packs_used);
        self.prefetched_bytes_used = self
            .prefetched_bytes_used
            .saturating_add(other.prefetched_bytes_used);
        self.catalog_directory_hits = self
            .catalog_directory_hits
            .saturating_add(other.catalog_directory_hits);
        self.catalog_directory_bytes = self
            .catalog_directory_bytes
            .saturating_add(other.catalog_directory_bytes);
        self.local_catalog_reads = self
            .local_catalog_reads
            .saturating_add(other.local_catalog_reads);
        self.local_catalog_latency
            .accumulate(&other.local_catalog_latency);
        self.do_requests = self.do_requests.saturating_add(other.do_requests);
        self.do_bytes_tx = self.do_bytes_tx.saturating_add(other.do_bytes_tx);
        self.do_bytes_rx = self.do_bytes_rx.saturating_add(other.do_bytes_rx);
        self.do_retries = self.do_retries.saturating_add(other.do_retries);
        self.do_failures = self.do_failures.saturating_add(other.do_failures);
        self.do_latency.accumulate(&other.do_latency);
        self.peak_inflight_downloads = self
            .peak_inflight_downloads
            .max(other.peak_inflight_downloads);
        self.peak_cache_bytes = self.peak_cache_bytes.max(other.peak_cache_bytes);
        if self.fg_first_read_ns == 0 {
            self.fg_first_read_ns = other.fg_first_read_ns;
        } else if other.fg_first_read_ns > 0 {
            self.fg_first_read_ns = self.fg_first_read_ns.min(other.fg_first_read_ns);
        }
        self.fg_read_ops = self.fg_read_ops.saturating_add(other.fg_read_ops);
        for (dst, src) in self
            .fg_latency_buckets
            .iter_mut()
            .zip(other.fg_latency_buckets)
        {
            *dst = dst.saturating_add(src);
        }
        self.s3.requests = self.s3.requests.saturating_add(other.s3.requests);
        self.s3.get_requests = self.s3.get_requests.saturating_add(other.s3.get_requests);
        self.s3.range_requests = self
            .s3
            .range_requests
            .saturating_add(other.s3.range_requests);
        self.s3.put_requests = self.s3.put_requests.saturating_add(other.s3.put_requests);
        self.s3.bytes_tx = self.s3.bytes_tx.saturating_add(other.s3.bytes_tx);
        self.s3.bytes_rx = self.s3.bytes_rx.saturating_add(other.s3.bytes_rx);
        self.s3.retries = self.s3.retries.saturating_add(other.s3.retries);
        self.s3.failures = self.s3.failures.saturating_add(other.s3.failures);
    }

    /// Returns a window delta `self - before` across session, cache, and S3 counters.
    pub fn since(&self, before: &Self) -> Self {
        let mut fg_latency_buckets = [0u64; HISTOGRAM_BUCKETS];
        for (idx, (a, b)) in self
            .fg_latency_buckets
            .iter()
            .zip(before.fg_latency_buckets)
            .enumerate()
        {
            fg_latency_buckets[idx] = a.saturating_sub(b);
        }
        Self {
            enabled: self.enabled,
            window_elapsed_ns: self
                .window_elapsed_ns
                .saturating_sub(before.window_elapsed_ns),
            fg_whole_requests: self
                .fg_whole_requests
                .saturating_sub(before.fg_whole_requests),
            fg_whole_bytes: self.fg_whole_bytes.saturating_sub(before.fg_whole_bytes),
            fg_whole_retries: self
                .fg_whole_retries
                .saturating_sub(before.fg_whole_retries),
            fg_whole_failures: self
                .fg_whole_failures
                .saturating_sub(before.fg_whole_failures),
            fg_whole_latency: self.fg_whole_latency.since(&before.fg_whole_latency),
            fg_range_requests: self
                .fg_range_requests
                .saturating_sub(before.fg_range_requests),
            fg_range_bytes: self.fg_range_bytes.saturating_sub(before.fg_range_bytes),
            fg_range_retries: self
                .fg_range_retries
                .saturating_sub(before.fg_range_retries),
            fg_range_failures: self
                .fg_range_failures
                .saturating_sub(before.fg_range_failures),
            fg_range_latency: self.fg_range_latency.since(&before.fg_range_latency),
            fg_put_requests: self.fg_put_requests.saturating_sub(before.fg_put_requests),
            fg_put_bytes_tx: self.fg_put_bytes_tx.saturating_sub(before.fg_put_bytes_tx),
            fg_put_retries: self.fg_put_retries.saturating_sub(before.fg_put_retries),
            fg_put_failures: self.fg_put_failures.saturating_sub(before.fg_put_failures),
            fg_put_latency: self.fg_put_latency.since(&before.fg_put_latency),
            fg_cache_hits_whole: self
                .fg_cache_hits_whole
                .saturating_sub(before.fg_cache_hits_whole),
            fg_cache_hits_range: self
                .fg_cache_hits_range
                .saturating_sub(before.fg_cache_hits_range),
            fg_coalesced_waits: self
                .fg_coalesced_waits
                .saturating_sub(before.fg_coalesced_waits),
            fg_coalesced_hits: self
                .fg_coalesced_hits
                .saturating_sub(before.fg_coalesced_hits),
            fg_coalesced_timeouts: self
                .fg_coalesced_timeouts
                .saturating_sub(before.fg_coalesced_timeouts),
            fg_coalesced_fallbacks: self
                .fg_coalesced_fallbacks
                .saturating_sub(before.fg_coalesced_fallbacks),
            fg_coalesced_wait_ns: self
                .fg_coalesced_wait_ns
                .saturating_sub(before.fg_coalesced_wait_ns),
            fg_coalesced_wait_latency: self
                .fg_coalesced_wait_latency
                .since(&before.fg_coalesced_wait_latency),
            fg_range_to_whole_promotions: self
                .fg_range_to_whole_promotions
                .saturating_sub(before.fg_range_to_whole_promotions),
            fg_fd_invalidation_fallbacks: self
                .fg_fd_invalidation_fallbacks
                .saturating_sub(before.fg_fd_invalidation_fallbacks),
            fg_failures: self.fg_failures.saturating_sub(before.fg_failures),
            fg_cancellations: self
                .fg_cancellations
                .saturating_sub(before.fg_cancellations),
            integrity_rejections: self
                .integrity_rejections
                .saturating_sub(before.integrity_rejections),
            bg_prefetch_requests: self
                .bg_prefetch_requests
                .saturating_sub(before.bg_prefetch_requests),
            bg_prefetch_bytes: self
                .bg_prefetch_bytes
                .saturating_sub(before.bg_prefetch_bytes),
            bg_prefetch_packs_completed: self
                .bg_prefetch_packs_completed
                .saturating_sub(before.bg_prefetch_packs_completed),
            bg_prefetch_packs_cancelled: self
                .bg_prefetch_packs_cancelled
                .saturating_sub(before.bg_prefetch_packs_cancelled),
            bg_prefetch_packs_failed: self
                .bg_prefetch_packs_failed
                .saturating_sub(before.bg_prefetch_packs_failed),
            bg_prefetch_skipped_active: self
                .bg_prefetch_skipped_active
                .saturating_sub(before.bg_prefetch_skipped_active),
            bg_prefetch_latency: self.bg_prefetch_latency.since(&before.bg_prefetch_latency),
            duplicate_pack_downloads: self
                .duplicate_pack_downloads
                .saturating_sub(before.duplicate_pack_downloads),
            concurrent_dup_fg_fg: self
                .concurrent_dup_fg_fg
                .saturating_sub(before.concurrent_dup_fg_fg),
            concurrent_dup_fg_prefetch: self
                .concurrent_dup_fg_prefetch
                .saturating_sub(before.concurrent_dup_fg_prefetch),
            prefetched_packs_used: self
                .prefetched_packs_used
                .saturating_sub(before.prefetched_packs_used),
            prefetched_bytes_used: self
                .prefetched_bytes_used
                .saturating_sub(before.prefetched_bytes_used),
            catalog_directory_hits: self
                .catalog_directory_hits
                .saturating_sub(before.catalog_directory_hits),
            catalog_directory_bytes: self
                .catalog_directory_bytes
                .saturating_sub(before.catalog_directory_bytes),
            local_catalog_reads: self
                .local_catalog_reads
                .saturating_sub(before.local_catalog_reads),
            local_catalog_latency: self
                .local_catalog_latency
                .since(&before.local_catalog_latency),
            do_requests: self.do_requests.saturating_sub(before.do_requests),
            do_bytes_tx: self.do_bytes_tx.saturating_sub(before.do_bytes_tx),
            do_bytes_rx: self.do_bytes_rx.saturating_sub(before.do_bytes_rx),
            do_retries: self.do_retries.saturating_sub(before.do_retries),
            do_failures: self.do_failures.saturating_sub(before.do_failures),
            do_latency: self.do_latency.since(&before.do_latency),
            peak_inflight_downloads: self.peak_inflight_downloads,
            peak_cache_bytes: self.peak_cache_bytes,
            fg_first_read_ns: self.fg_first_read_ns,
            fg_read_ops: self.fg_read_ops.saturating_sub(before.fg_read_ops),
            fg_latency_buckets,
            cache: self.cache.since(&before.cache),
            s3: S3MetricsSnapshot {
                enabled: self.s3.enabled,
                requests: self.s3.requests.saturating_sub(before.s3.requests),
                get_requests: self.s3.get_requests.saturating_sub(before.s3.get_requests),
                range_requests: self
                    .s3
                    .range_requests
                    .saturating_sub(before.s3.range_requests),
                put_requests: self.s3.put_requests.saturating_sub(before.s3.put_requests),
                bytes_tx: self.s3.bytes_tx.saturating_sub(before.s3.bytes_tx),
                bytes_rx: self.s3.bytes_rx.saturating_sub(before.s3.bytes_rx),
                retries: self.s3.retries.saturating_sub(before.s3.retries),
                failures: self.s3.failures.saturating_sub(before.s3.failures),
            },
        }
    }
}
