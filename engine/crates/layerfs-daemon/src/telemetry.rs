//! The daemon's half of a traced reply: Commit storage and construction
//! receipts and kernel opcode counts. Phase timing and SQL work are the Store
//! service's ([`layerfs_store_service::telemetry`]).
use crate::workspace::{Failure, Success};
use layerfs_protocol::sdk::SdkValue;
pub(crate) use layerfs_store_service::telemetry::{delta, sql, sql_values};
use layerfs_store_service::telemetry::{named, timing};
pub use layerfs_store_service::telemetry::{phase, recording, timed, Recording};
use layerfs_telemetry::timer::TimingReport;

/// The telemetry of one traced request: its timing, its Store SQL work, the
/// Workspace's kernel opcode counts when given, the Commit's storage
/// diagnostics and construction receipt when it committed, and the failed
/// diagnostic write, if any.
pub(crate) fn value(
    reports: Vec<TimingReport>,
    outcome: &Result<Success, Failure>,
    diagnostic: Option<&std::io::Error>,
    [sql, delta, fuse, cloudflare]: [Option<SdkValue>; 4],
) -> SdkValue {
    let mut fields = vec![("timing".to_owned(), timing(&reports))];
    for (name, value) in [
        ("sql", sql),
        ("delta", delta),
        ("fuse", fuse),
        ("cloudflare", cloudflare),
    ] {
        fields.extend(value.map(|value| (name.to_owned(), value)));
    }
    let (namespace, storage) = crate::application::commit_parts(outcome);
    if let Some(storage) = storage {
        fields.push((
            "storage".to_owned(),
            named(
                &STORAGE_FIELDS,
                &crate::application::storage_values(storage),
            ),
        ));
    }
    if let Some(work) = namespace.and_then(|namespace| namespace.work) {
        fields.push((
            "construction".to_owned(),
            named(
                &NAMESPACE_FIELDS,
                &crate::application::namespace_values(&work),
            ),
        ));
    }
    if let Some(error) = diagnostic {
        fields.push(("diagnosticError".to_owned(), error_value(error)));
    }
    SdkValue::Map(fields)
}

/// The Workspace's kernel opcode counts, frame dispositions, largest request
/// sizes and per-opcode callback nanoseconds (`ns`) since attach.
#[cfg(target_os = "linux")]
pub(crate) fn fuse(w: &layerfs_fuse::request::OpcodeWork) -> SdkValue {
    use layerfs_fuse::request::Opcode;
    let extra = [
        ("served", w.served),
        ("inline", w.inline),
        ("refused", w.refused),
        ("terminal", w.terminal),
        ("forget_units", w.forget_units),
        ("store_units", w.store_units),
        ("largest_read", w.largest_read),
        ("largest_write", w.largest_write),
        ("lookup_missing", w.lookup_missing),
        ("served_ns", w.served_ns),
    ];
    let int = |(name, value): (&str, u64)| (name.to_owned(), SdkValue::Int(value as i64));
    // Callback wall time per opcode (#352 F-032), only for opcodes that ran.
    let nanos = Opcode::NAMES
        .iter()
        .copied()
        .zip(w.nanos)
        .filter(|(_, value)| *value > 0)
        .map(int)
        .collect();
    let mut fields: Vec<_> = Opcode::NAMES
        .iter()
        .copied()
        .zip(w.opcodes)
        .chain(extra)
        .map(int)
        .collect();
    fields.push(("ns".to_owned(), SdkValue::Map(nanos)));
    // Steps inside the callbacks: [count, ns] for the steps that ran.
    use layerfs_fuse::request::Phase;
    let phases = Phase::NAMES
        .iter()
        .zip(w.phase_counts.iter().zip(w.phase_nanos))
        .filter(|(_, (count, _))| **count > 0)
        .map(|(name, (count, nanos))| {
            (
                (*name).to_owned(),
                SdkValue::List(vec![
                    SdkValue::Int(*count as i64),
                    SdkValue::Int(nanos as i64),
                ]),
            )
        })
        .collect();
    fields.push(("phases".to_owned(), SdkValue::Map(phases)));
    if let Some(rm) = &w.read_metrics {
        use layerfs_fuse::request::ReadOpKind;
        let lat_map: Vec<(String, SdkValue)> = ReadOpKind::NAMES
            .iter()
            .enumerate()
            .filter_map(|(i, name)| {
                let sum = rm.latencies[i].summary();
                let errs = rm.errors[i];
                if sum.count == 0 && errs == 0 {
                    return None;
                }
                let mut m = vec![
                    ("count".to_owned(), SdkValue::Int(sum.count as i64)),
                    ("sum_ns".to_owned(), SdkValue::Int(sum.sum_ns as i64)),
                    ("min_ns".to_owned(), SdkValue::Int(sum.min_ns as i64)),
                    ("max_ns".to_owned(), SdkValue::Int(sum.max_ns as i64)),
                    ("p50_us".to_owned(), SdkValue::Int(sum.p50_us as i64)),
                    ("p95_us".to_owned(), SdkValue::Int(sum.p95_us as i64)),
                    ("p99_us".to_owned(), SdkValue::Int(sum.p99_us as i64)),
                    ("errors".to_owned(), SdkValue::Int(errs as i64)),
                ];
                if *name == "read" {
                    m.push((
                        "requested_bytes".to_owned(),
                        SdkValue::Int(rm.read_requested_bytes as i64),
                    ));
                    m.push((
                        "returned_bytes".to_owned(),
                        SdkValue::Int(rm.read_returned_bytes as i64),
                    ));
                }
                Some(((*name).to_owned(), SdkValue::Map(m)))
            })
            .collect();
        fields.push(("read_latencies".to_owned(), SdkValue::Map(lat_map)));
    }
    SdkValue::Map(fields)
}

fn latency_value(snap: &layerfs_telemetry::histogram::LatencySnapshot) -> SdkValue {
    let s = snap.summary();
    SdkValue::map([
        ("count", SdkValue::Int(s.count as i64)),
        ("sum_ns", SdkValue::Int(s.sum_ns as i64)),
        ("min_ns", SdkValue::Int(s.min_ns as i64)),
        ("max_ns", SdkValue::Int(s.max_ns as i64)),
        ("p50_us", SdkValue::Int(s.p50_us as i64)),
        ("p95_us", SdkValue::Int(s.p95_us as i64)),
        ("p99_us", SdkValue::Int(s.p99_us as i64)),
    ])
}

/// Bounded, credential-free Cloudflare read/cache/prefetch diagnostics.
pub fn cloudflare(cf: &layerfs_persistence::CloudflareReadMetrics) -> SdkValue {
    use layerfs_persistence::CloudflareReadMetrics as Cf;
    SdkValue::map([
        ("enabled", SdkValue::Bool(cf.enabled)),
        ("window_model", SdkValue::text(Cf::WINDOW_MODEL)),
        ("async_attribution", SdkValue::text(Cf::ASYNC_ATTRIBUTION)),
        (
            "window_elapsed_ns",
            SdkValue::Int(cf.window_elapsed_ns as i64),
        ),
        (
            "fg_first_read_ns",
            SdkValue::Int(cf.fg_first_read_ns as i64),
        ),
        ("fg_read_ops", SdkValue::Int(cf.fg_read_ops as i64)),
        (
            "fg_latency_p50_us",
            SdkValue::Int((cf.latency_percentile_ms(0.50) * 1000.0) as i64),
        ),
        (
            "fg_latency_p95_us",
            SdkValue::Int((cf.latency_percentile_ms(0.95) * 1000.0) as i64),
        ),
        (
            "fg_whole",
            SdkValue::map([
                ("requests", SdkValue::Int(cf.fg_whole_requests as i64)),
                ("bytes_rx", SdkValue::Int(cf.fg_whole_bytes as i64)),
                ("retries", SdkValue::Int(cf.fg_whole_retries as i64)),
                ("failures", SdkValue::Int(cf.fg_whole_failures as i64)),
                ("cache_hits", SdkValue::Int(cf.fg_cache_hits_whole as i64)),
                ("latency", latency_value(&cf.fg_whole_latency)),
            ]),
        ),
        (
            "fg_range",
            SdkValue::map([
                ("requests", SdkValue::Int(cf.fg_range_requests as i64)),
                ("bytes_rx", SdkValue::Int(cf.fg_range_bytes as i64)),
                ("retries", SdkValue::Int(cf.fg_range_retries as i64)),
                ("failures", SdkValue::Int(cf.fg_range_failures as i64)),
                ("cache_hits", SdkValue::Int(cf.fg_cache_hits_range as i64)),
                (
                    "promoted_whole",
                    SdkValue::Int(cf.fg_range_to_whole_promotions as i64),
                ),
                (
                    "fd_invalidation_fallbacks",
                    SdkValue::Int(cf.fg_fd_invalidation_fallbacks as i64),
                ),
                ("latency", latency_value(&cf.fg_range_latency)),
            ]),
        ),
        (
            "fg_put",
            SdkValue::map([
                ("requests", SdkValue::Int(cf.fg_put_requests as i64)),
                ("bytes_tx", SdkValue::Int(cf.fg_put_bytes_tx as i64)),
                ("retries", SdkValue::Int(cf.fg_put_retries as i64)),
                ("failures", SdkValue::Int(cf.fg_put_failures as i64)),
                ("latency", latency_value(&cf.fg_put_latency)),
            ]),
        ),
        (
            "cache",
            SdkValue::map([
                ("whole_hits", SdkValue::Int(cf.cache.whole_hits as i64)),
                ("whole_misses", SdkValue::Int(cf.cache.whole_misses as i64)),
                ("range_hits", SdkValue::Int(cf.cache.range_hits as i64)),
                ("range_misses", SdkValue::Int(cf.cache.range_misses as i64)),
                ("handle_hits", SdkValue::Int(cf.cache.handle_hits as i64)),
                (
                    "handle_misses",
                    SdkValue::Int(cf.cache.handle_misses as i64),
                ),
                ("hit_bytes", SdkValue::Int(cf.cache.hit_bytes as i64)),
                ("evictions", SdkValue::Int(cf.cache.evictions as i64)),
                (
                    "evicted_bytes",
                    SdkValue::Int(cf.cache.evicted_bytes as i64),
                ),
                (
                    "resident_bytes",
                    SdkValue::Int(cf.cache.resident_bytes as i64),
                ),
                (
                    "resident_packs",
                    SdkValue::Int(cf.cache.resident_packs as i64),
                ),
                (
                    "peak_cache_bytes",
                    SdkValue::Int(cf.peak_cache_bytes as i64),
                ),
                ("puts_fg", SdkValue::Int(cf.cache.puts_fg as i64)),
                (
                    "puts_fg_bytes",
                    SdkValue::Int(cf.cache.puts_fg_bytes as i64),
                ),
                ("puts_skipped", SdkValue::Int(cf.cache.puts_skipped as i64)),
                (
                    "prefetched_stored_packs",
                    SdkValue::Int(cf.cache.prefetched_stored_packs as i64),
                ),
                (
                    "prefetched_stored_bytes",
                    SdkValue::Int(cf.cache.prefetched_stored_bytes as i64),
                ),
                (
                    "prefetched_used_packs",
                    SdkValue::Int(cf.cache.prefetched_used_packs as i64),
                ),
                (
                    "prefetched_unused_packs",
                    SdkValue::Int(cf.cache.prefetched_unused_packs as i64),
                ),
                (
                    "prefetched_used_bytes",
                    SdkValue::Int(cf.cache.prefetched_used_bytes as i64),
                ),
                (
                    "prefetched_unused_bytes",
                    SdkValue::Int(cf.cache.prefetched_unused_bytes as i64),
                ),
                (
                    "prefetched_hit_bytes_served",
                    SdkValue::Int(cf.cache.prefetched_hit_bytes_served as i64),
                ),
            ]),
        ),
        (
            "prefetch",
            SdkValue::map([
                ("requests", SdkValue::Int(cf.bg_prefetch_requests as i64)),
                ("bytes_rx", SdkValue::Int(cf.bg_prefetch_bytes as i64)),
                (
                    "packs_completed",
                    SdkValue::Int(cf.bg_prefetch_packs_completed as i64),
                ),
                (
                    "packs_cancelled",
                    SdkValue::Int(cf.bg_prefetch_packs_cancelled as i64),
                ),
                (
                    "packs_failed",
                    SdkValue::Int(cf.bg_prefetch_packs_failed as i64),
                ),
                (
                    "skipped_active",
                    SdkValue::Int(cf.bg_prefetch_skipped_active as i64),
                ),
                ("packs_used", SdkValue::Int(cf.prefetched_packs_used as i64)),
                ("bytes_used", SdkValue::Int(cf.prefetched_bytes_used as i64)),
                ("latency", latency_value(&cf.bg_prefetch_latency)),
            ]),
        ),
        (
            "concurrency",
            SdkValue::map([
                (
                    "duplicate_pack_downloads",
                    SdkValue::Int(cf.duplicate_pack_downloads as i64),
                ),
                (
                    "concurrent_dup_fg_fg",
                    SdkValue::Int(cf.concurrent_dup_fg_fg as i64),
                ),
                (
                    "concurrent_dup_fg_prefetch",
                    SdkValue::Int(cf.concurrent_dup_fg_prefetch as i64),
                ),
                (
                    "coalesced_waits",
                    SdkValue::Int(cf.fg_coalesced_waits as i64),
                ),
                ("coalesced_hits", SdkValue::Int(cf.fg_coalesced_hits as i64)),
                (
                    "coalesced_timeouts",
                    SdkValue::Int(cf.fg_coalesced_timeouts as i64),
                ),
                (
                    "coalesced_fallbacks",
                    SdkValue::Int(cf.fg_coalesced_fallbacks as i64),
                ),
                (
                    "coalesced_wait_ns",
                    SdkValue::Int(cf.fg_coalesced_wait_ns as i64),
                ),
                (
                    "coalesced_wait_latency",
                    latency_value(&cf.fg_coalesced_wait_latency),
                ),
                (
                    "peak_inflight_downloads",
                    SdkValue::Int(cf.peak_inflight_downloads as i64),
                ),
                (
                    "fg_cancellations",
                    SdkValue::Int(cf.fg_cancellations as i64),
                ),
                (
                    "integrity_rejections",
                    SdkValue::Int(cf.integrity_rejections as i64),
                ),
            ]),
        ),
        (
            "catalog",
            SdkValue::map([
                (
                    "directory_hits",
                    SdkValue::Int(cf.catalog_directory_hits as i64),
                ),
                (
                    "directory_bytes",
                    SdkValue::Int(cf.catalog_directory_bytes as i64),
                ),
                ("local_reads", SdkValue::Int(cf.local_catalog_reads as i64)),
                (
                    "local_read_latency",
                    latency_value(&cf.local_catalog_latency),
                ),
            ]),
        ),
        (
            "do",
            SdkValue::map([
                ("requests", SdkValue::Int(cf.do_requests as i64)),
                ("bytes_tx", SdkValue::Int(cf.do_bytes_tx as i64)),
                ("bytes_rx", SdkValue::Int(cf.do_bytes_rx as i64)),
                ("retries", SdkValue::Int(cf.do_retries as i64)),
                ("failures", SdkValue::Int(cf.do_failures as i64)),
                ("latency", latency_value(&cf.do_latency)),
            ]),
        ),
        (
            "s3_reconcile",
            SdkValue::map([
                (
                    "r2_get_requests",
                    SdkValue::Int(cf.total_r2_get_requests() as i64),
                ),
                (
                    "r2_total_requests",
                    SdkValue::Int(cf.total_r2_requests() as i64),
                ),
                (
                    "r2_total_bytes_rx",
                    SdkValue::Int(cf.total_r2_bytes_rx() as i64),
                ),
                ("s3_requests", SdkValue::Int(cf.s3.requests as i64)),
                ("s3_get_requests", SdkValue::Int(cf.s3.get_requests as i64)),
                (
                    "s3_range_requests",
                    SdkValue::Int(cf.s3.range_requests as i64),
                ),
                ("s3_put_requests", SdkValue::Int(cf.s3.put_requests as i64)),
                ("s3_bytes_rx", SdkValue::Int(cf.s3.bytes_rx as i64)),
                ("s3_bytes_tx", SdkValue::Int(cf.s3.bytes_tx as i64)),
                ("s3_retries", SdkValue::Int(cf.s3.retries as i64)),
                ("s3_failures", SdkValue::Int(cf.s3.failures as i64)),
            ]),
        ),
    ])
}

/// Telemetry that did not fit the reply frame beside the reply.
pub(crate) fn oversized() -> SdkValue {
    SdkValue::map([(
        "diagnosticError",
        SdkValue::map([
            ("kind", SdkValue::text("Oversized")),
            (
                "message",
                SdkValue::text("telemetry does not fit the reply frame"),
            ),
        ]),
    )])
}

fn error_value(error: &std::io::Error) -> SdkValue {
    SdkValue::map([
        ("kind", SdkValue::text(format!("{:?}", error.kind()))),
        ("message", SdkValue::text(error.to_string())),
    ])
}

/// The Commit storage diagnostics, in observation section 16 order.
pub(crate) const STORAGE_FIELDS: [&str; 42] = [
    "policy",
    "locate",
    "read_packs",
    "read_pack_selections",
    "whole_selected",
    "whole_due_density",
    "whole_due_singleton",
    "whole_due_small",
    "whole_due_reuse",
    "range_selected",
    "range_scan_bytes",
    "range_acquired_bytes",
    "range_materialized_bytes",
    "value_groups",
    "signatures",
    "reserve",
    "initial_reservations",
    "reservation_refills",
    "publish",
    "payload_reads",
    "payload_read_bytes",
    "pack_read_bytes",
    "pack_write_bytes",
    "pooled_packs",
    "pooled_groups",
    "reserved_directory_bytes",
    "ordinal_reservations",
    "locator_hits",
    "locator_misses",
    "locator_evictions",
    "locator_eviction_probes",
    "locator_second_chances",
    "locator_bookkeeping_live_peak_bytes",
    "pack_hits",
    "pack_misses",
    "pack_evictions",
    "pack_evicted_bytes",
    "directory_validations",
    "directory_unshared_walks",
    "directory_entry_bounds",
    "prefetch_group_decodes",
    "forced_seals",
];

/// The Commit captured namespace work, in observation section 15 order.
pub(crate) const NAMESPACE_FIELDS: [&str; 47] = [
    "inode_rows",
    "entry_rows",
    "inode_pages",
    "entry_pages",
    "change_pages",
    "largest_page",
    "parent_points",
    "base_lookups",
    "headers_written",
    "headers_dropped",
    "values_written",
    "fresh_serials",
    "tombstones_skipped",
    "files_constructed",
    "files_unchanged",
    "symlinks",
    "metadata_built",
    "metadata_patched",
    "record_jobs",
    "header_opens",
    "header_rows",
    "header_points",
    "change_opens",
    "change_rows",
    "change_points",
    "value_opens",
    "value_rows",
    "value_points",
    "fresh_opens",
    "fresh_rows",
    "fresh_points",
    "window_jobs",
    "normalize_ns",
    "values_ns",
    "update_ns",
    "inode_page_ns",
    "file_ns",
    "file_bind_ns",
    "file_source_ns",
    "values_emit_ns",
    "values_record_ns",
    "update_record_ns",
    "update_capture_ns",
    "update_emit_ns",
    "backing_calls",
    "backing_keys",
    "backing_ns",
];
