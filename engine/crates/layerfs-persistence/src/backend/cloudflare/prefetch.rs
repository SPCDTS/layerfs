//! Background closure prefetcher (`layerfs-cf-prefetch`) warming local pack
//! cache from R2 without blocking mount or read calls.
use super::coordination::{FlightKey, InFlightCoordinator, JoinResult};
use super::local_catalog::LocalCatalog;
use super::objects::s3_to_persistence;
use super::pack_cache::{PackCache, StreamPutOutcome};
use super::read_metrics::ReadMetricsRecorder;
use crate::backend::sqlite::session::rows;
use crate::config::cloudflare::CloudflareReadPolicy;
use crate::s3::{RemoteError, S3Client, TransferObserver};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;

const MAX_PREFETCH_PARALLEL_LEGACY: usize = 16;
const MAX_PREFETCH_PARALLEL_COORDINATED: usize = 4;

struct CancelObserver<'a>(&'a AtomicBool, Option<&'a InFlightCoordinator>);

impl TransferObserver for CancelObserver<'_> {
    fn stopped(&self) -> bool {
        self.0.load(Ordering::Acquire) || self.1.is_some_and(InFlightCoordinator::is_closed)
    }
}

#[derive(Debug)]
pub(crate) struct PrefetchHandle {
    cancel: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl PrefetchHandle {
    pub(crate) fn start(
        catalog: Arc<LocalCatalog>,
        cache: Arc<PackCache>,
        r2: Arc<S3Client>,
        max_packs: usize,
        metrics: Arc<ReadMetricsRecorder>,
        coordinator: Arc<InFlightCoordinator>,
        policy: CloudflareReadPolicy,
    ) -> Self {
        let cancel = Arc::new(AtomicBool::new(false));
        let bg_cancel = Arc::clone(&cancel);
        let thread = std::thread::Builder::new()
            .name("layerfs-cf-prefetch".to_owned())
            .spawn(move || {
                run_prefetch(
                    &catalog,
                    &cache,
                    &r2,
                    &bg_cancel,
                    max_packs,
                    &metrics,
                    &coordinator,
                    policy,
                );
            })
            .ok();
        Self { cancel, thread }
    }

    pub(crate) fn cancel(&mut self) {
        self.cancel.store(true, Ordering::Release);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for PrefetchHandle {
    fn drop(&mut self) {
        self.cancel();
    }
}

#[allow(clippy::too_many_arguments)]
fn run_prefetch(
    catalog: &LocalCatalog,
    cache: &PackCache,
    r2: &S3Client,
    cancel: &AtomicBool,
    max_packs: usize,
    metrics: &ReadMetricsRecorder,
    coordinator: &Arc<InFlightCoordinator>,
    policy: CloudflareReadPolicy,
) {
    if cancel.load(Ordering::Acquire) || coordinator.is_closed() || max_packs == 0 {
        return;
    }
    let candidates = collect_head_packs(catalog, max_packs);
    let mut missing: Vec<([u8; 32], usize)> = Vec::new();
    for (digest, len) in candidates {
        if cancel.load(Ordering::Acquire) || coordinator.is_closed() {
            return;
        }
        if !cache.has_pack(&digest) {
            missing.push((digest, len));
        }
    }
    if missing.is_empty() {
        return;
    }

    let parallel = match policy {
        CloudflareReadPolicy::Coordinated => MAX_PREFETCH_PARALLEL_COORDINATED,
        CloudflareReadPolicy::Legacy => MAX_PREFETCH_PARALLEL_LEGACY,
    };

    // Fetch missing packs in parallel waves while streaming straight into PackCache temp files.
    for chunk in missing.chunks(parallel) {
        if cancel.load(Ordering::Acquire) || coordinator.is_closed() {
            return;
        }
        if policy == CloudflareReadPolicy::Coordinated {
            while coordinator.should_bg_yield() {
                if cancel.load(Ordering::Acquire) || coordinator.is_closed() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        let (budget, avail) = cache.effective_budget_bytes();
        if avail < 128 * 1024 * 1024 || cache.cached_bytes() >= budget {
            return;
        }
        let observer = CancelObserver(
            cancel,
            (policy == CloudflareReadPolicy::Coordinated).then_some(coordinator.as_ref()),
        );
        if chunk.len() == 1 {
            let (digest, expected) = chunk[0];
            prefetch_one_pack(
                cache,
                r2,
                &observer,
                cancel,
                digest,
                expected,
                metrics,
                coordinator,
                policy,
            );
            continue;
        }
        std::thread::scope(|scope| {
            for (digest, len) in chunk {
                if cancel.load(Ordering::Acquire) || coordinator.is_closed() {
                    return;
                }
                let expected = *len;
                let d = *digest;
                let obs = &observer;
                let _ = std::thread::Builder::new()
                    .name("layerfs-cf-prefetch-w".to_owned())
                    .spawn_scoped(scope, move || {
                        if cancel.load(Ordering::Acquire) || coordinator.is_closed() {
                            return;
                        }
                        prefetch_one_pack(
                            cache,
                            r2,
                            obs,
                            cancel,
                            d,
                            expected,
                            metrics,
                            coordinator,
                            policy,
                        );
                    });
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
fn prefetch_one_pack(
    cache: &PackCache,
    r2: &S3Client,
    observer: &CancelObserver<'_>,
    cancel: &AtomicBool,
    digest: [u8; 32],
    expected: usize,
    metrics: &ReadMetricsRecorder,
    coordinator: &Arc<InFlightCoordinator>,
    policy: CloudflareReadPolicy,
) {
    if observer.stopped() {
        return;
    }
    if policy == CloudflareReadPolicy::Coordinated {
        while coordinator.should_bg_yield() {
            if observer.stopped() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if cache.has_pack(&digest) {
            metrics.note_bg_skipped_active();
            return;
        }
    }
    let leader_guard = if policy == CloudflareReadPolicy::Coordinated {
        match coordinator.join_or_start(FlightKey {
            digest,
            expected_len: expected,
        }) {
            JoinResult::Leader(guard) => Some(guard),
            JoinResult::Wait(_) | JoinResult::Bypass => {
                metrics.note_bg_skipped_active();
                return;
            }
        }
    } else {
        None
    };

    let key = format!("packs/{}", super::codec::hex_encode(&digest));
    let mut downloaded_bytes = 0u64;
    let mut dl_elapsed = Duration::ZERO;
    let mut fetched = false;
    let res = cache.put_pack_streaming_origin(&digest, expected, true, |out| {
        let _active_guard = (policy == CloudflareReadPolicy::Legacy)
            .then(|| coordinator.track_uncoalesced_download(digest, true));
        fetched = true;
        metrics.record_download_fingerprint(&digest);
        let dl_started = metrics.is_enabled().then(std::time::Instant::now);
        let res = r2.download_file_observed(&key, None, out, Some(observer));
        if let Some(t0) = dl_started {
            dl_elapsed = t0.elapsed();
        }
        match res {
            Ok(n) => {
                downloaded_bytes = n;
                Ok(n)
            }
            Err(RemoteError::Cancelled | RemoteError::Stopped) => {
                Err(layerfs_storage::port::PersistenceError::BackendUnavailable)
            }
            Err(e) => Err(s3_to_persistence(e)),
        }
    });
    if fetched {
        metrics.note_bg_prefetch_request(downloaded_bytes);
        metrics.note_bg_prefetch_latency(dl_elapsed);
    }
    match res {
        Ok(StreamPutOutcome::Admitted) => {
            if let Some(guard) = leader_guard {
                guard.complete_disk();
            }
            metrics.note_bg_completed();
            metrics.note_cache_bytes(cache.cached_bytes());
        }
        Ok(StreamPutOutcome::AlreadyCached) => {
            if let Some(guard) = leader_guard {
                guard.complete_disk();
            }
            metrics.note_bg_skipped_active();
        }
        Ok(StreamPutOutcome::SkippedBudget) => {
            if let Some(guard) = leader_guard {
                guard.complete_no_cache();
            }
            metrics.note_bg_skipped_active();
        }
        Ok(StreamPutOutcome::IntegrityRejected) => {
            if let Some(guard) = leader_guard {
                guard.fail();
            }
            if cancel.load(Ordering::Acquire) || coordinator.is_closed() {
                metrics.note_bg_cancelled();
            } else {
                metrics.note_integrity_rejection();
                metrics.note_bg_failed();
            }
        }
        Ok(StreamPutOutcome::IoFailed) | Err(_) => {
            if let Some(guard) = leader_guard {
                guard.fail();
            }
            if cancel.load(Ordering::Acquire) || coordinator.is_closed() {
                metrics.note_bg_cancelled();
            } else {
                metrics.note_bg_failed();
            }
        }
    }
}

fn collect_head_packs(catalog: &LocalCatalog, limit: usize) -> Vec<([u8; 32], usize)> {
    let Ok(rows) = catalog.with_read_tx(|tx| {
        let mut pack_ids = std::collections::BTreeSet::new();

        // 1. Metadata packs (domain = 0) up to `limit`.
        let mut meta_stmt = tx
            .prepare("SELECT pack_id FROM pack WHERE domain = 0 ORDER BY pack_id DESC LIMIT ?1")
            .map_err(rows::error)?;
        let meta_mapped = meta_stmt
            .query_map([limit as i64], |r| r.get::<_, i64>(0))
            .map_err(rows::error)?;
        for pid in meta_mapped {
            pack_ids.insert(pid.map_err(rows::error)?);
        }

        // 2. Live layer_stack and branch head roots + their ancestor pack closures.
        let mut root_stmt = tx
            .prepare(
                "SELECT ol.pack_id, ol.ancestors
                 FROM object_location ol
                 WHERE ol.object_id IN (
                     SELECT l.root_id
                     FROM layer_stack s
                     JOIN layer l ON l.layer_id = s.head_layer_id
                     WHERE s.head_layer_id IS NOT NULL
                       AND NOT EXISTS (
                           SELECT 1 FROM layer_stack_retired sr
                           WHERE sr.layer_stack_id = s.layer_stack_id
                       )
                     UNION
                     SELECT COALESCE(c.root_id, bl.root_id)
                     FROM branch b
                     JOIN layer bl ON bl.layer_id = b.base_layer_id
                     LEFT JOIN \"commit\" c ON c.commit_id = b.head_commit_id
                     WHERE NOT EXISTS (
                           SELECT 1 FROM branch_retired br
                           WHERE br.branch_id = b.branch_id
                       )
                       AND NOT EXISTS (
                           SELECT 1 FROM layer_stack_retired sr
                           WHERE sr.layer_stack_id = b.layer_stack_id
                       )
                 )
                 LIMIT ?1",
            )
            .map_err(rows::error)?;
        let root_mapped = root_stmt
            .query_map([limit as i64], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, Option<Vec<u8>>>(1)?))
            })
            .map_err(rows::error)?;
        for item in root_mapped {
            let (own_pid, anc_opt) = item.map_err(rows::error)?;
            pack_ids.insert(own_pid);
            if let Some(anc_bytes) = anc_opt {
                if let Some(entries) = super::objects_sql::decode_ancestors(own_pid, &anc_bytes) {
                    for entry in entries {
                        pack_ids.insert(entry.pack_id);
                        if pack_ids.len() >= limit * 2 {
                            break;
                        }
                    }
                }
            }
        }

        if pack_ids.is_empty() {
            return Ok(Vec::new());
        }
        let ids: Vec<i64> = pack_ids
            .into_iter()
            .take(900.min(limit.saturating_mul(2)))
            .collect();
        let placeholders = std::iter::repeat_n("?", ids.len())
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "SELECT digest, length
             FROM pack
             WHERE pack_id IN ({placeholders})
             ORDER BY domain ASC, pack_id DESC
             LIMIT ?"
        );
        let mut stmt = tx.prepare(&sql).map_err(rows::error)?;
        let limit_i64 = limit as i64;
        let mut params: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(ids.len() + 1);
        for id in &ids {
            params.push(id);
        }
        params.push(&limit_i64);
        let mapped = stmt
            .query_map(params.as_slice(), |r| {
                Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?))
            })
            .map_err(rows::error)?;
        let mut out = Vec::new();
        for item in mapped {
            let (digest_vec, len) = item.map_err(rows::error)?;
            if let (Ok(d), Ok(l)) = (<[u8; 32]>::try_from(digest_vec), usize::try_from(len)) {
                out.push((d, l));
            }
        }
        Ok(out)
    }) else {
        return Vec::new();
    };
    rows
}
