//! Parallel R2 pack/range read execution and `read_scoped_pack` helpers for [`CloudflareStorage`].
use super::super::coordination::{
    check_not_closed, FlightKey, JoinResult, WaitOutcome, COALESCE_WAIT_TIMEOUT,
};
use super::{pack_r2_key, s3_to_persistence, CloudflareStorage, MAX_PARALLEL_R2, SPAN_FILL};
use crate::config::cloudflare::CloudflareReadPolicy;
use crate::s3::{RemoteError, Span, TransferObserver};
use layerfs_storage::location::PackInfo;
use layerfs_storage::policy::{DEPENDENCY_PACK_CACHE_BYTES, PACK_LIMIT, READ_OBJECT_LIMIT};
use layerfs_storage::port::{
    AcquiredPackRead, GroupRead, GroupReadAnswer, PackRange, PackReadChoice, PackReadPlan,
    PersistedPack, PersistenceError,
};
use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

const WHOLE_CACHE_PACK_LIMIT: usize = 4 * 1024 * 1024;
const SCOPED_SCAN_SLACK_BYTES: usize = 64 * 1024;

struct StorageCancelObserver<'a>(&'a AtomicBool);

impl TransferObserver for StorageCancelObserver<'_> {
    fn stopped(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
}

pub(super) fn read_scoped_pack_impl(
    storage: &CloudflareStorage,
    id: i64,
    plan: &mut dyn PackReadPlan,
) -> Result<AcquiredPackRead, PersistenceError> {
    if id <= 0 {
        return Err(PersistenceError::Malformed);
    }
    if storage.read_policy == CloudflareReadPolicy::Coordinated {
        check_not_closed(&storage.closed)?;
    }
    let infos = storage.read_pack_infos(&[id])?;
    let (info, directory) = infos.into_iter().next().ok_or(PersistenceError::Missing)?;
    let started = std::time::Instant::now();
    if let Some(handle) = storage.cache.get_handle(info.key.as_bytes(), info.length)? {
        storage.metrics.note_fg_cache_hit_whole();
        if let Some(used_bytes) = storage.cache.mark_fg_use(info.key.as_bytes()) {
            storage.metrics.note_prefetched_pack_used(used_bytes);
        }
        storage.metrics.record_fg_latency(started.elapsed());
        return AcquiredPackRead::acquire(info, plan, &mut |offset: usize, dst: &mut [u8]| {
            if let Some(end) = offset.checked_add(dst.len()) {
                if end <= directory.len() {
                    dst.copy_from_slice(&directory[offset..end]);
                    storage.metrics.note_catalog_directory_hit(dst.len() as u64);
                    return Ok(());
                }
            }
            if handle.read_exact_at(dst, offset as u64).is_ok() {
                storage.cache.mark_fg_read_range(
                    info.key.as_bytes(),
                    info.length,
                    offset,
                    dst.len(),
                );
                return Ok(());
            }
            storage.cache.invalidate_open_fd(info.key.as_bytes());
            storage.metrics.note_fd_invalidation_fallback();
            let slice = storage.fetch_pack_range_raw(info, offset, dst.len())?;
            dst.copy_from_slice(&slice);
            Ok(())
        });
    }
    if info.length <= PACK_LIMIT {
        let pack = storage.fetch_whole_pack(info)?;
        let whole = pack.body();
        return AcquiredPackRead::acquire(info, plan, &mut |offset: usize, dst: &mut [u8]| {
            let end = offset
                .checked_add(dst.len())
                .ok_or(PersistenceError::Malformed)?;
            let slice = whole.get(offset..end).ok_or(PersistenceError::Malformed)?;
            dst.copy_from_slice(slice);
            Ok(())
        });
    }

    let preloaded: RefCell<Vec<(usize, Vec<u8>)>> = RefCell::new(Vec::new());
    let mut preloader = PreloadPlan {
        storage,
        inner: plan,
        preloaded: &preloaded,
    };
    let acquired = AcquiredPackRead::acquire(
        info,
        &mut preloader,
        &mut |offset: usize, dst: &mut [u8]| {
            if let Some(end) = offset.checked_add(dst.len()) {
                if end <= directory.len() {
                    dst.copy_from_slice(&directory[offset..end]);
                    storage.metrics.note_catalog_directory_hit(dst.len() as u64);
                    return Ok(());
                }
            }
            if let Some(end) = offset.checked_add(dst.len()) {
                let spans = preloaded.borrow();
                if let Some((base, buf)) = spans
                    .iter()
                    .find(|(s, b)| offset >= *s && end <= *s + b.len())
                {
                    let rel = offset - *base;
                    dst.copy_from_slice(&buf[rel..rel + dst.len()]);
                    return Ok(());
                }
            }
            let slice = storage.fetch_pack_range_raw(info, offset, dst.len())?;
            dst.copy_from_slice(&slice);
            Ok(())
        },
    )?;
    if let AcquiredPackRead::Whole(ref pack) = acquired {
        storage.cache.put_pack(info.key.as_bytes(), pack.body());
    }
    Ok(acquired)
}

struct PreloadPlan<'a> {
    storage: &'a CloudflareStorage,
    inner: &'a mut dyn PackReadPlan,
    preloaded: &'a RefCell<Vec<(usize, Vec<u8>)>>,
}

impl PackReadPlan for PreloadPlan<'_> {
    fn select(
        &mut self,
        info: PackInfo,
        prefix: &[u8],
    ) -> Result<PackReadChoice, PersistenceError> {
        let choice = self.inner.select(info, prefix)?;
        if let PackReadChoice::Ranges(ref ranges) = choice {
            if scoped_ranges_valid(info, prefix.len(), ranges) {
                let spans = coalesce_ranges(ranges, info.length, SPAN_FILL)?;
                let cache_ok = self.storage.cache.can_cache_len(info.length);
                let promote_whole = match self.storage.read_policy {
                    CloudflareReadPolicy::Legacy => {
                        info.length <= WHOLE_CACHE_PACK_LIMIT && cache_ok
                    }
                    CloudflareReadPolicy::Coordinated => {
                        if info.length <= WHOLE_CACHE_PACK_LIMIT && cache_ok {
                            let mut evicted = Vec::new();
                            self.storage.cache.drain_evictions(&mut evicted);
                            let (access_count, _, covered_est) = self
                                .storage
                                .access_tracker
                                .lock()
                                .map(|mut t| {
                                    for digest in &evicted {
                                        t.invalidate(digest);
                                    }
                                    t.record_spans(*info.key.as_bytes(), info.length, &spans)
                                })
                                .unwrap_or((1, 0, 0));
                            let reuse_worth_caching = (access_count == 2
                                && covered_est >= info.length / 4)
                                || access_count >= 3;
                            let promote = spans.len() >= 2 || reuse_worth_caching;
                            if promote {
                                self.storage.metrics.note_range_to_whole_promotion();
                            }
                            promote
                        } else {
                            false
                        }
                    }
                };
                if promote_whole {
                    let pack = self.storage.fetch_whole_pack(info)?;
                    *self.preloaded.borrow_mut() = vec![(0, pack.into_parts().1)];
                } else {
                    let fetched = fetch_pack_spans_parallel(self.storage, info, &spans)?;
                    if info.length > WHOLE_CACHE_PACK_LIMIT || !cache_ok {
                        for (start, bytes) in &fetched {
                            self.storage.cache.put_span(
                                info.key.as_bytes(),
                                info.length,
                                *start,
                                bytes,
                            );
                        }
                    }
                    *self.preloaded.borrow_mut() = fetched;
                }
            }
        }
        Ok(choice)
    }
}

fn scoped_ranges_valid(info: PackInfo, prefix: usize, ranges: &[PackRange]) -> bool {
    if ranges.is_empty() || ranges.len() > READ_OBJECT_LIMIT || prefix > info.length {
        return false;
    }
    let mut end = 0usize;
    let Some(mut bytes) = prefix.checked_add(SCOPED_SCAN_SLACK_BYTES.min(info.length - prefix))
    else {
        return false;
    };
    for range in ranges {
        if range.length == 0 || range.offset < end {
            return false;
        }
        let Some(next_end) = range.offset.checked_add(range.length) else {
            return false;
        };
        if next_end > info.length {
            return false;
        }
        let Some(next_bytes) = bytes.checked_add(range.length) else {
            return false;
        };
        end = next_end;
        bytes = next_bytes;
    }
    bytes <= DEPENDENCY_PACK_CACHE_BYTES
}

fn fetch_pack_spans_parallel(
    storage: &CloudflareStorage,
    info: PackInfo,
    spans: &[(usize, usize)],
) -> Result<Vec<(usize, Vec<u8>)>, PersistenceError> {
    if spans.is_empty() {
        return Ok(Vec::new());
    }
    if spans.len() == 1 {
        let (start, end) = spans[0];
        let bytes = storage.fetch_pack_range_raw(info, start, end - start)?;
        return Ok(vec![(start, bytes)]);
    }
    let mut out = Vec::with_capacity(spans.len());
    for chunk in spans.chunks(MAX_PARALLEL_R2) {
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(chunk.len());
            for &(start, end) in chunk {
                let spawned = std::thread::Builder::new()
                    .name("layerfs-cf-r2".to_owned())
                    .spawn_scoped(scope, move || {
                        storage
                            .fetch_pack_range_raw(info, start, end - start)
                            .map(|bytes| (start, bytes))
                    })
                    .map_err(|_| PersistenceError::BackendUnavailable)?;
                handles.push(spawned);
            }
            for h in handles {
                let item = h.join().map_err(|_| PersistenceError::Uncertain)??;
                out.push(item);
            }
            Ok::<(), PersistenceError>(())
        })?;
    }
    Ok(out)
}

pub(super) fn fetch_whole_packs_parallel(
    storage: &CloudflareStorage,
    misses: &[(usize, PackInfo)],
) -> Result<Vec<(usize, PersistedPack)>, PersistenceError> {
    if misses.len() == 1 {
        let (idx, info) = misses[0];
        return Ok(vec![(idx, fetch_whole_pack_uncached_impl(storage, info)?)]);
    }
    let mut out = Vec::with_capacity(misses.len());
    for chunk in misses.chunks(MAX_PARALLEL_R2) {
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(chunk.len());
            for (idx, info) in chunk {
                let idx = *idx;
                let info = *info;
                let spawned = std::thread::Builder::new()
                    .name("layerfs-cf-r2".to_owned())
                    .spawn_scoped(scope, move || {
                        fetch_whole_pack_uncached_impl(storage, info).map(|p| (idx, p))
                    })
                    .map_err(|_| PersistenceError::BackendUnavailable)?;
                handles.push(spawned);
            }
            for h in handles {
                let item = h.join().map_err(|_| PersistenceError::Uncertain)??;
                out.push(item);
            }
            Ok::<(), PersistenceError>(())
        })?;
    }
    Ok(out)
}

enum FetchJob {
    Whole {
        task_pos: usize,
        pack: PackInfo,
    },
    WholeForRanges {
        task_pos: usize,
        pack: PackInfo,
    },
    Span {
        task_pos: usize,
        start: usize,
        len: usize,
        pack: PackInfo,
    },
}

enum JobOutput {
    Whole(usize, Result<PersistedPack, PersistenceError>),
    WholeForRanges(usize, Result<PersistedPack, PersistenceError>),
    Span(usize, usize, Result<Vec<u8>, PersistenceError>),
}

pub(super) type GroupReadBatchItem = (usize, Result<GroupReadAnswer, PersistenceError>);

pub(super) fn fetch_group_reads_parallel(
    storage: &CloudflareStorage,
    tasks: &[(usize, GroupRead)],
) -> Result<Vec<GroupReadBatchItem>, PersistenceError> {
    let mut task_answers: Vec<Option<Result<GroupReadAnswer, PersistenceError>>> =
        (0..tasks.len()).map(|_| None).collect();
    let mut task_spans: Vec<Vec<(usize, Vec<u8>)>> = vec![Vec::new(); tasks.len()];
    let mut expected_spans: Vec<usize> = vec![0; tasks.len()];
    let mut jobs: Vec<FetchJob> = Vec::with_capacity(tasks.len());

    for (task_pos, (_, read)) in tasks.iter().enumerate() {
        if read.ranges.is_empty() {
            jobs.push(FetchJob::Whole {
                task_pos,
                pack: read.pack,
            });
            continue;
        }
        let spans = match coalesce_ranges(&read.ranges, read.pack.length, SPAN_FILL) {
            Ok(s) => s,
            Err(e) => {
                task_answers[task_pos] = Some(Err(e));
                continue;
            }
        };
        let span_bytes: usize = spans.iter().map(|(s, e)| e - s).sum();
        let whole_efficient = match storage.read_policy {
            CloudflareReadPolicy::Legacy => {
                (spans.len() == 1 && spans[0] == (0, read.pack.length))
                    || read.pack.length <= WHOLE_CACHE_PACK_LIMIT
                    || (spans.len() > 2 && span_bytes >= read.pack.length / 2)
            }
            CloudflareReadPolicy::Coordinated => {
                if spans.len() == 1 && spans[0] == (0, read.pack.length) {
                    true
                } else {
                    let cache_ok = storage.cache.can_cache_len(read.pack.length);
                    let fkey = FlightKey {
                        digest: *read.pack.key.as_bytes(),
                        expected_len: read.pack.length,
                    };
                    let inflight = storage.coordinator.find_active(&fkey).is_some();
                    let mut evicted = Vec::new();
                    storage.cache.drain_evictions(&mut evicted);
                    let (access_count, _prev_covered_est, covered_est) = storage
                        .access_tracker
                        .lock()
                        .map(|mut t| {
                            for digest in &evicted {
                                t.invalidate(digest);
                            }
                            t.record_spans(*read.pack.key.as_bytes(), read.pack.length, &spans)
                        })
                        .unwrap_or((1, 0, span_bytes));
                    let inflight_small = read.pack.length <= PACK_LIMIT && inflight;
                    let multi_span_large = read.pack.length > PACK_LIMIT && spans.len() >= 2;
                    let multi_range_dense = spans.len() > 2 && span_bytes >= read.pack.length / 2;
                    let reuse_worth_caching = (access_count == 2
                        && covered_est >= read.pack.length / 4)
                        || access_count >= 3;
                    let promote = read.pack.length <= WHOLE_CACHE_PACK_LIMIT
                        && cache_ok
                        && (inflight_small
                            || multi_span_large
                            || multi_range_dense
                            || reuse_worth_caching);
                    if promote && (multi_span_large || multi_range_dense || reuse_worth_caching) {
                        storage.metrics.note_range_to_whole_promotion();
                    }
                    promote
                }
            }
        };
        if whole_efficient {
            jobs.push(FetchJob::WholeForRanges {
                task_pos,
                pack: read.pack,
            });
        } else {
            expected_spans[task_pos] = spans.len();
            for (start, end) in spans {
                jobs.push(FetchJob::Span {
                    task_pos,
                    start,
                    len: end - start,
                    pack: read.pack,
                });
            }
        }
    }

    let mut job_outputs = Vec::with_capacity(jobs.len());
    if jobs.len() == 1 {
        job_outputs.push(run_fetch_job(storage, &jobs[0]));
    } else if !jobs.is_empty() {
        for chunk in jobs.chunks(MAX_PARALLEL_R2) {
            std::thread::scope(|scope| {
                let mut handles = Vec::with_capacity(chunk.len());
                for job in chunk {
                    let spawned = std::thread::Builder::new()
                        .name("layerfs-cf-r2".to_owned())
                        .spawn_scoped(scope, move || run_fetch_job(storage, job))
                        .map_err(|_| PersistenceError::BackendUnavailable)?;
                    handles.push(spawned);
                }
                for h in handles {
                    let out = h.join().map_err(|_| PersistenceError::Uncertain)?;
                    job_outputs.push(out);
                }
                Ok::<(), PersistenceError>(())
            })?;
        }
    }

    for out in job_outputs {
        match out {
            JobOutput::Whole(task_pos, res) => {
                if let Err(
                    err @ (PersistenceError::BackendUnavailable | PersistenceError::Uncertain),
                ) = &res
                {
                    return Err(err.clone());
                }
                task_answers[task_pos] = Some(res.map(GroupReadAnswer::Whole));
            }
            JobOutput::WholeForRanges(task_pos, res) => {
                if let Err(
                    err @ (PersistenceError::BackendUnavailable | PersistenceError::Uncertain),
                ) = &res
                {
                    return Err(err.clone());
                }
                let ranges = &tasks[task_pos].1.ranges;
                task_answers[task_pos] = Some(res.and_then(|pack| {
                    let mut slices = Vec::with_capacity(ranges.len());
                    for r in ranges {
                        let slice = pack
                            .body()
                            .get(r.offset..r.offset + r.length)
                            .ok_or(PersistenceError::Malformed)?;
                        slices.push(slice.to_vec());
                    }
                    Ok(GroupReadAnswer::Ranges(slices))
                }));
            }
            JobOutput::Span(task_pos, start, res) => {
                if let Err(
                    err @ (PersistenceError::BackendUnavailable | PersistenceError::Uncertain),
                ) = &res
                {
                    return Err(err.clone());
                }
                match res {
                    Ok(bytes) => {
                        let pack = tasks[task_pos].1.pack;
                        if pack.length > WHOLE_CACHE_PACK_LIMIT
                            || !storage.cache.can_cache_len(pack.length)
                        {
                            storage
                                .cache
                                .put_span(pack.key.as_bytes(), pack.length, start, &bytes);
                        }
                        task_spans[task_pos].push((start, bytes));
                    }
                    Err(e) => {
                        if task_answers[task_pos].is_none() {
                            task_answers[task_pos] = Some(Err(e));
                        }
                    }
                }
            }
        }
    }

    let mut final_out = Vec::with_capacity(tasks.len());
    for (task_pos, (orig_idx, read)) in tasks.iter().enumerate() {
        if let Some(ans) = task_answers[task_pos].take() {
            final_out.push((*orig_idx, ans));
            continue;
        }
        let fetched = &task_spans[task_pos];
        if fetched.len() != expected_spans[task_pos] {
            final_out.push((*orig_idx, Err(PersistenceError::Missing)));
            continue;
        }
        let mut slices = Vec::with_capacity(read.ranges.len());
        let mut err = None;
        for r in &read.ranges {
            let Some((base, buf)) = fetched
                .iter()
                .find(|(s, b)| r.offset >= *s && r.offset + r.length <= *s + b.len())
            else {
                err = Some(PersistenceError::Malformed);
                break;
            };
            let rel = r.offset - *base;
            slices.push(buf[rel..rel + r.length].to_vec());
        }
        let ans = match err {
            Some(e) => Err(e),
            None => Ok(GroupReadAnswer::Ranges(slices)),
        };
        final_out.push((*orig_idx, ans));
    }
    Ok(final_out)
}

fn run_fetch_job(storage: &CloudflareStorage, job: &FetchJob) -> JobOutput {
    match job {
        FetchJob::Whole { task_pos, pack } => {
            JobOutput::Whole(*task_pos, fetch_whole_pack_uncached_impl(storage, *pack))
        }
        FetchJob::WholeForRanges { task_pos, pack } => {
            JobOutput::WholeForRanges(*task_pos, fetch_whole_pack_uncached_impl(storage, *pack))
        }
        FetchJob::Span {
            task_pos,
            start,
            len,
            pack,
        } => JobOutput::Span(
            *task_pos,
            *start,
            fetch_pack_range_raw_uncached_impl(storage, *pack, *start, *len),
        ),
    }
}

fn coalesce_ranges(
    ranges: &[PackRange],
    pack_len: usize,
    fill: usize,
) -> Result<Vec<(usize, usize)>, PersistenceError> {
    let mut sorted: Vec<(usize, usize)> = ranges
        .iter()
        .map(|r| {
            let end = r.offset.checked_add(r.length).filter(|e| *e <= pack_len)?;
            Some((r.offset, end))
        })
        .collect::<Option<Vec<_>>>()
        .ok_or(PersistenceError::Malformed)?;
    sorted.sort_unstable();
    let mut spans: Vec<(usize, usize)> = Vec::new();
    for (start, end) in sorted {
        if let Some(last) = spans.last_mut() {
            if start <= last.1.saturating_add(fill) {
                last.1 = last.1.max(end);
                continue;
            }
        }
        spans.push((start, end));
    }
    Ok(spans)
}

pub(super) fn fetch_whole_pack_impl(
    storage: &CloudflareStorage,
    info: PackInfo,
) -> Result<PersistedPack, PersistenceError> {
    fetch_whole_pack_inner(storage, info, true)
}

fn fetch_whole_pack_uncached_impl(
    storage: &CloudflareStorage,
    info: PackInfo,
) -> Result<PersistedPack, PersistenceError> {
    fetch_whole_pack_inner(storage, info, false)
}

fn fetch_whole_pack_inner(
    storage: &CloudflareStorage,
    info: PackInfo,
    check_cache: bool,
) -> Result<PersistedPack, PersistenceError> {
    let started = std::time::Instant::now();
    if storage.read_policy == CloudflareReadPolicy::Coordinated {
        check_not_closed(&storage.closed)?;
    }
    if check_cache {
        if let Some(bytes) = storage.cache.get_whole(info.key.as_bytes(), info.length)? {
            let pack = PersistedPack::authenticate(info, bytes)?;
            storage.metrics.note_fg_cache_hit_whole();
            if let Some(used_bytes) = storage.cache.mark_fg_use(info.key.as_bytes()) {
                storage.metrics.note_prefetched_pack_used(used_bytes);
            }
            storage.metrics.record_fg_latency(started.elapsed());
            return Ok(pack);
        }
    }
    if storage.read_policy == CloudflareReadPolicy::Legacy {
        return download_whole_pack_direct_impl(storage, info, started, false).map(|(p, _)| p);
    }

    let fkey = FlightKey {
        digest: *info.key.as_bytes(),
        expected_len: info.length,
    };
    match storage.coordinator.join_or_start(fkey) {
        JoinResult::Wait(slot) => {
            match storage.coordinator.wait_slot(&slot, COALESCE_WAIT_TIMEOUT) {
                WaitOutcome::Bytes(arc) => {
                    if let Ok(pack) = PersistedPack::authenticate(info, (*arc).clone()) {
                        storage.metrics.note_coalesced_hit();
                        storage.metrics.record_fg_latency(started.elapsed());
                        return Ok(pack);
                    }
                    storage.metrics.note_coalesced_fallback();
                }
                WaitOutcome::OnDisk => {
                    if let Some(bytes) =
                        storage.cache.get_whole(info.key.as_bytes(), info.length)?
                    {
                        if let Ok(pack) = PersistedPack::authenticate(info, bytes) {
                            storage.metrics.note_coalesced_hit();
                            if let Some(used_bytes) = storage.cache.mark_fg_use(info.key.as_bytes())
                            {
                                storage.metrics.note_prefetched_pack_used(used_bytes);
                            }
                            storage.metrics.record_fg_latency(started.elapsed());
                            return Ok(pack);
                        }
                    }
                    storage.metrics.note_coalesced_fallback();
                }
                WaitOutcome::Aborted => {
                    storage.metrics.note_fg_cancellation();
                    return Err(PersistenceError::BackendUnavailable);
                }
                WaitOutcome::Fallback | WaitOutcome::Timeout => {}
            }
            download_whole_pack_direct_impl(storage, info, started, true).map(|(p, _)| p)
        }
        JoinResult::Leader(guard) => {
            match download_whole_pack_direct_impl(storage, info, started, true) {
                Ok((pack, cached)) => {
                    if info.length <= PACK_LIMIT {
                        guard.complete_bytes(Arc::new(pack.body().to_vec()));
                    } else if cached {
                        guard.complete_disk();
                    } else {
                        guard.complete_no_cache();
                    }
                    Ok(pack)
                }
                Err(e) => {
                    guard.fail();
                    Err(e)
                }
            }
        }
        JoinResult::Bypass => {
            let _active_guard = storage
                .coordinator
                .track_uncoalesced_download(*info.key.as_bytes(), false);
            download_whole_pack_direct_impl(storage, info, started, true).map(|(p, _)| p)
        }
    }
}

fn download_whole_pack_direct_impl(
    storage: &CloudflareStorage,
    info: PackInfo,
    started: std::time::Instant,
    coordinated: bool,
) -> Result<(PersistedPack, bool), PersistenceError> {
    let _fg_guard = coordinated.then(|| storage.coordinator.enter_fg());
    let _active_guard = (!coordinated).then(|| {
        storage
            .coordinator
            .track_uncoalesced_download(*info.key.as_bytes(), false)
    });
    let key = pack_r2_key(&info);
    storage.r2_ops.fetch_add(1, Ordering::Relaxed);
    storage
        .metrics
        .record_download_fingerprint(info.key.as_bytes());
    let mut bytes = Vec::with_capacity(info.length);
    let obs = StorageCancelObserver(&storage.closed);
    let dl_started = storage.metrics.is_enabled().then(std::time::Instant::now);
    let dl_res = if coordinated {
        storage
            .r2
            .download_file_observed(&key, None, &mut bytes, Some(&obs))
    } else {
        storage.r2.download_file(&key, None, &mut bytes)
    };
    let dl_elapsed = dl_started.map(|t| t.elapsed()).unwrap_or_default();
    if let Err(err) = dl_res {
        storage.metrics.note_fg_whole(bytes.len() as u64);
        if matches!(err, RemoteError::Cancelled | RemoteError::Stopped)
            || (coordinated && storage.closed.load(Ordering::Acquire))
        {
            storage.metrics.note_fg_whole_latency(dl_elapsed, false);
            storage.metrics.note_fg_cancellation();
            return Err(PersistenceError::BackendUnavailable);
        }
        storage.metrics.note_fg_whole_latency(dl_elapsed, true);
        storage.metrics.note_fg_failure();
        storage.metrics.record_fg_latency(started.elapsed());
        return Err(s3_to_persistence(err));
    }
    storage.metrics.note_fg_whole(bytes.len() as u64);
    if coordinated && storage.closed.load(Ordering::Acquire) {
        storage.metrics.note_fg_whole_latency(dl_elapsed, false);
        storage.metrics.note_fg_cancellation();
        return Err(PersistenceError::BackendUnavailable);
    }
    if bytes.len() != info.length {
        storage.metrics.note_fg_whole_latency(dl_elapsed, true);
        storage.metrics.note_integrity_rejection();
        storage.metrics.note_fg_failure();
        storage.metrics.record_fg_latency(started.elapsed());
        return Err(PersistenceError::Malformed);
    }
    let pack = match PersistedPack::authenticate(info, bytes) {
        Ok(p) => p,
        Err(e) => {
            storage.metrics.note_fg_whole_latency(dl_elapsed, true);
            storage.metrics.note_integrity_rejection();
            storage.metrics.note_fg_failure();
            storage.metrics.record_fg_latency(started.elapsed());
            return Err(e);
        }
    };
    storage.metrics.note_fg_whole_latency(dl_elapsed, false);
    let cached = storage.cache.put_pack(info.key.as_bytes(), pack.body());
    storage
        .metrics
        .note_cache_bytes(storage.cache.cached_bytes());
    storage.metrics.record_fg_latency(started.elapsed());
    Ok((pack, cached))
}

pub(super) fn fetch_pack_range_raw_impl(
    storage: &CloudflareStorage,
    info: PackInfo,
    offset: usize,
    len: usize,
) -> Result<Vec<u8>, PersistenceError> {
    fetch_pack_range_raw_inner(storage, info, offset, len, true)
}

fn fetch_pack_range_raw_uncached_impl(
    storage: &CloudflareStorage,
    info: PackInfo,
    offset: usize,
    len: usize,
) -> Result<Vec<u8>, PersistenceError> {
    fetch_pack_range_raw_inner(storage, info, offset, len, false)
}

fn fetch_pack_range_raw_inner(
    storage: &CloudflareStorage,
    info: PackInfo,
    offset: usize,
    len: usize,
    check_cache: bool,
) -> Result<Vec<u8>, PersistenceError> {
    let started = std::time::Instant::now();
    if storage.read_policy == CloudflareReadPolicy::Coordinated {
        check_not_closed(&storage.closed)?;
    }
    if check_cache {
        if let Some(bytes) =
            storage
                .cache
                .get_range(info.key.as_bytes(), info.length, offset, len)?
        {
            storage.metrics.note_fg_cache_hit_range();
            if let Some(used_bytes) = storage.cache.mark_fg_use(info.key.as_bytes()) {
                storage.metrics.note_prefetched_pack_used(used_bytes);
            }
            storage.metrics.record_fg_latency(started.elapsed());
            return Ok(bytes);
        }
    }
    if storage.read_policy == CloudflareReadPolicy::Coordinated {
        let fkey = FlightKey {
            digest: *info.key.as_bytes(),
            expected_len: info.length,
        };
        if let Some(slot) = storage.coordinator.find_active(&fkey) {
            match storage.coordinator.wait_slot(&slot, COALESCE_WAIT_TIMEOUT) {
                WaitOutcome::Bytes(arc) => {
                    if let Some(slice) =
                        offset.checked_add(len).and_then(|end| arc.get(offset..end))
                    {
                        storage.metrics.note_coalesced_hit();
                        storage.metrics.record_fg_latency(started.elapsed());
                        return Ok(slice.to_vec());
                    }
                    storage.metrics.note_coalesced_fallback();
                }
                WaitOutcome::OnDisk => {
                    if let Some(bytes) =
                        storage
                            .cache
                            .get_range(info.key.as_bytes(), info.length, offset, len)?
                    {
                        storage.metrics.note_coalesced_hit();
                        if let Some(used_bytes) = storage.cache.mark_fg_use(info.key.as_bytes()) {
                            storage.metrics.note_prefetched_pack_used(used_bytes);
                        }
                        storage.metrics.record_fg_latency(started.elapsed());
                        return Ok(bytes);
                    }
                    storage.metrics.note_coalesced_fallback();
                }
                WaitOutcome::Aborted => {
                    storage.metrics.note_fg_cancellation();
                    return Err(PersistenceError::BackendUnavailable);
                }
                WaitOutcome::Fallback | WaitOutcome::Timeout => {}
            }
        }
    }
    let coordinated = storage.read_policy == CloudflareReadPolicy::Coordinated;
    let _fg_guard = coordinated.then(|| storage.coordinator.enter_fg());
    let key = pack_r2_key(&info);
    storage.r2_ops.fetch_add(1, Ordering::Relaxed);
    let mut bytes = Vec::with_capacity(len.min(4 * 1024 * 1024));
    let obs = StorageCancelObserver(&storage.closed);
    let dl_started = storage.metrics.is_enabled().then(std::time::Instant::now);
    let dl_res = if coordinated {
        storage.r2.download_file_observed(
            &key,
            Some(Span {
                offset: offset as u64,
                length: len as u64,
            }),
            &mut bytes,
            Some(&obs),
        )
    } else {
        storage.r2.download_file(
            &key,
            Some(Span {
                offset: offset as u64,
                length: len as u64,
            }),
            &mut bytes,
        )
    };
    let dl_elapsed = dl_started.map(|t| t.elapsed()).unwrap_or_default();
    if let Err(err) = dl_res {
        storage.metrics.note_fg_range(bytes.len() as u64);
        if matches!(err, RemoteError::Cancelled | RemoteError::Stopped)
            || (coordinated && storage.closed.load(Ordering::Acquire))
        {
            storage.metrics.note_fg_range_latency(dl_elapsed, false);
            storage.metrics.note_fg_cancellation();
            return Err(PersistenceError::BackendUnavailable);
        }
        storage.metrics.note_fg_range_latency(dl_elapsed, true);
        storage.metrics.note_fg_failure();
        storage.metrics.record_fg_latency(started.elapsed());
        return Err(s3_to_persistence(err));
    }
    storage.metrics.note_fg_range(bytes.len() as u64);
    if coordinated && storage.closed.load(Ordering::Acquire) {
        storage.metrics.note_fg_range_latency(dl_elapsed, false);
        storage.metrics.note_fg_cancellation();
        return Err(PersistenceError::BackendUnavailable);
    }
    if bytes.len() != len {
        storage.metrics.note_fg_range_latency(dl_elapsed, true);
        storage.metrics.note_integrity_rejection();
        storage.metrics.note_fg_failure();
        storage.metrics.record_fg_latency(started.elapsed());
        return Err(PersistenceError::Malformed);
    }
    storage.metrics.note_fg_range_latency(dl_elapsed, false);
    storage.metrics.record_fg_latency(started.elapsed());
    Ok(bytes)
}
