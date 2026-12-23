//! `CloudflareStorage` implementing [`PackPersistence`] over local
//! `catalog.sqlite`, local NVMe `PackCache`, R2 `S3Client`, and DO `/v1/{reserve,publish}`.
#[path = "objects_read.rs"]
mod objects_read;
use super::client::{parse_change_entries, DoClient, DoError};
use super::codec::{hex_encode, JsonValue};
use super::coordination::{check_not_closed, InFlightCoordinator, PackAccessTracker};
use super::fused_inline::CloudflareCapabilities;
use super::lease::{CloudflareLeaseStatus, LeaseHandle};
use super::local_catalog::LocalCatalog;
use super::merge_scratch::CloudflareScratch;
use super::objects_publish::{build_publish_waves, parse_lost_ids};
pub(crate) use super::objects_sql::{
    inode_values_tx, locate_chains_tx, locate_tx, read_pack_rows_tx, read_policy_tx, signatures_tx,
    ChainPacks,
};
use super::pack_cache::PackCache;
use super::prefetch::PrefetchHandle;
use super::read_metrics::{CloudflareReadMetrics, ReadMetricsRecorder};
use crate::backend::error::BackendError;
use crate::backend::sqlite::session::rows;
use crate::config::cloudflare::CloudflareReadPolicy;
use crate::s3::{RemoteError, S3Client};
use crate::SqlWork;
use layerfs_content::ObjectId;
use layerfs_storage::location::{
    InodeValueRow, LocatedChains, LocatedObject, PackInfo, SignatureRow,
};
use layerfs_storage::policy::{
    DEPENDENCY_PACK_CACHE_BYTES, PACK_LIMIT, READ_OBJECT_LIMIT, SINGLETON_PACK_LIMIT,
    TRANSACTION_CANONICAL_BYTES_LIMIT,
};
use layerfs_storage::port::{
    AcquiredPackRead, GroupRead, GroupReadAnswer, PackPersistence, PackReadPlan, PersistedPack,
    PersistedPackRead, PersistenceError, Publication, Published, PublishedPack, Reserve, Reserved,
};
use layerfs_storage::StoragePolicy;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

pub(super) const SPAN_FILL: usize = 8 * 1024;
pub(super) const MAX_PARALLEL_R2: usize = 32;

#[derive(Default)]
pub(crate) struct PreReservedIds {
    pub(crate) next_pack_id: i64,
    pub(crate) rem_packs: usize,
    pub(crate) next_ordinal: u32,
    pub(crate) rem_ordinals: usize,
}

/// Application-owned bounded physical persistence over a Cloudflare Store
/// (Durable Object catalog + R2 pack storage + local NVMe cache).
pub struct CloudflareStorage {
    pub(crate) client: Arc<DoClient>,
    pub(crate) catalog: Arc<LocalCatalog>,
    pub(crate) cache: Arc<PackCache>,
    pub(crate) r2: Arc<S3Client>,
    pub(crate) scratch: Arc<CloudflareScratch>,
    pub(crate) incarnation: i64,
    pub(crate) binding: Vec<u8>,
    cached_policy: OnceLock<StoragePolicy>,
    chain_packs: Mutex<ChainPacks>,
    pub(crate) lane_token: Mutex<Option<(String, Arc<AtomicBool>)>>,
    pub(crate) pre_reserved: Mutex<PreReservedIds>,
    lease: Mutex<Option<LeaseHandle>>,
    prefetch: Mutex<Option<PrefetchHandle>>,
    is_derived_reader: bool,
    local_reads: AtomicU64,
    r2_ops: AtomicU64,
    pub(crate) metrics: Arc<ReadMetricsRecorder>,
    pub(crate) coordinator: Arc<InFlightCoordinator>,
    pub(crate) access_tracker: Mutex<PackAccessTracker>,
    pub(crate) closed: Arc<AtomicBool>,
    pub(crate) read_policy: CloudflareReadPolicy,
    pub(crate) capabilities: CloudflareCapabilities,
}

impl std::fmt::Debug for CloudflareStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CloudflareStorage")
            .field("store_key", &self.client.store_key())
            .field("incarnation", &self.incarnation)
            .field("cached_bytes", &self.cache.cached_bytes())
            .finish_non_exhaustive()
    }
}

impl CloudflareStorage {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        client: Arc<DoClient>,
        catalog: Arc<LocalCatalog>,
        cache: Arc<PackCache>,
        r2: Arc<S3Client>,
        scratch: Arc<CloudflareScratch>,
        incarnation: i64,
        binding: Vec<u8>,
        lease: Option<LeaseHandle>,
        prefetch: Option<PrefetchHandle>,
        metrics: Arc<ReadMetricsRecorder>,
        coordinator: Arc<InFlightCoordinator>,
        closed: Arc<AtomicBool>,
        read_policy: CloudflareReadPolicy,
        capabilities: CloudflareCapabilities,
    ) -> Self {
        Self {
            client,
            catalog,
            cache,
            r2,
            scratch,
            incarnation,
            binding,
            cached_policy: OnceLock::new(),
            chain_packs: Mutex::new(ChainPacks::default()),
            lane_token: Mutex::new(None),
            pre_reserved: Mutex::new(PreReservedIds::default()),
            lease: Mutex::new(lease),
            prefetch: Mutex::new(prefetch),
            is_derived_reader: false,
            local_reads: AtomicU64::new(0),
            r2_ops: AtomicU64::new(0),
            metrics,
            coordinator,
            access_tracker: Mutex::new(PackAccessTracker::default()),
            closed,
            read_policy,
            capabilities,
        }
    }

    pub(crate) fn derive_read_only(&self) -> Self {
        Self {
            client: Arc::clone(&self.client),
            catalog: Arc::clone(&self.catalog),
            cache: Arc::clone(&self.cache),
            r2: Arc::clone(&self.r2),
            scratch: Arc::clone(&self.scratch),
            incarnation: self.incarnation,
            binding: self.binding.clone(),
            cached_policy: self.cached_policy.clone(),
            chain_packs: Mutex::new(ChainPacks::default()),
            lane_token: Mutex::new(None),
            pre_reserved: Mutex::new(PreReservedIds::default()),
            lease: Mutex::new(None),
            prefetch: Mutex::new(None),
            is_derived_reader: true,
            local_reads: AtomicU64::new(0),
            r2_ops: AtomicU64::new(0),
            metrics: Arc::clone(&self.metrics),
            coordinator: Arc::clone(&self.coordinator),
            access_tracker: Mutex::new(PackAccessTracker::default()),
            closed: Arc::clone(&self.closed),
            read_policy: self.read_policy,
            capabilities: self.capabilities,
        }
    }

    /// Enables or disables detailed bounded read/prefetch diagnostics.
    pub fn set_read_metrics_enabled(&self, enabled: bool) {
        self.metrics.set_enabled(enabled);
        self.r2.set_metrics_enabled(enabled);
        self.cache.set_metrics_enabled(enabled);
    }

    /// Returns whether read diagnostics collection is currently enabled.
    pub fn read_metrics_enabled(&self) -> bool {
        self.metrics.is_enabled()
    }

    /// Returns a snapshot of bounded read/prefetch/cache/S3 diagnostics.
    pub fn read_metrics(&self) -> CloudflareReadMetrics {
        self.metrics
            .snapshot_with(self.cache.metrics_snapshot(), self.r2.metrics_snapshot())
    }

    /// Resets bounded read/prefetch/cache/S3 diagnostic counters.
    pub fn reset_read_metrics(&self) {
        self.metrics.reset();
        self.cache.reset_metrics();
        self.r2.reset_metrics();
    }

    /// Returns whether this handle is a derived read-only session sharing its owner's metrics.
    pub fn is_derived_reader(&self) -> bool {
        self.is_derived_reader
    }

    fn timed_catalog<T>(
        &self,
        op: impl FnOnce() -> Result<T, PersistenceError>,
    ) -> Result<T, PersistenceError> {
        self.local_reads.fetch_add(1, Ordering::Relaxed);
        if !self.metrics.is_enabled() {
            return op();
        }
        let started = std::time::Instant::now();
        let res = op();
        self.metrics.note_local_catalog_read(started.elapsed());
        res
    }

    /// Merge build records over local temporary SQLite scratch; writable sessions only.
    pub fn merge_scratch(&self) -> crate::MergeScratch {
        crate::MergeScratch {
            session: crate::storage::merge_records::Scratch::Cloudflare(Arc::clone(&self.scratch)),
        }
    }

    /// Counters of this session's attempted work, read without a query.
    pub fn diagnostics(&self) -> Result<SqlWork, PersistenceError> {
        let mut work = SqlWork::default();
        let do_trips = if self.is_derived_reader {
            0
        } else {
            self.client.round_trips()
        };
        work.round_trips = do_trips + self.r2_ops.load(Ordering::Relaxed);
        work.connect_ns = if self.is_derived_reader {
            0
        } else {
            self.client.connect_ns()
        };
        work.read_snapshots = self.local_reads.load(Ordering::Relaxed);
        Ok(work)
    }

    /// Refreshes local `catalog.sqlite` from the DO `/v1/sync` changelog.
    pub fn sync_catalog(&self) -> Result<u64, PersistenceError> {
        self.catalog.sync(&self.client).map_err(Into::into)
    }

    /// Cancels background prefetch, aborts in-flight read waiters, releases the active DO mount lease,
    /// and closes local catalog SQLite handles.
    pub fn close(&self) {
        if !self.is_derived_reader {
            self.coordinator.signal_close();
        }
        let prefetch_handle = self.prefetch.lock().ok().and_then(|mut g| g.take());
        if let Some(mut handle) = prefetch_handle {
            handle.cancel();
        }
        let lease_handle = self.lease.lock().ok().and_then(|mut g| g.take());
        if let Some(mut handle) = lease_handle {
            handle.stop_and_release();
        }
        if !self.is_derived_reader {
            self.catalog.close_connections();
        }
    }

    pub(crate) fn set_pinned_roots(&self, roots: Vec<String>) {
        if let Ok(guard) = self.lease.lock() {
            if let Some(lease) = guard.as_ref() {
                lease.set_pinned_roots(roots);
            }
        }
    }

    /// Returns the last observed status of this session's DO mount lease, if writable.
    pub fn lease_status(&self) -> Option<CloudflareLeaseStatus> {
        self.lease
            .lock()
            .ok()
            .and_then(|guard| guard.as_ref().map(LeaseHandle::status))
    }

    /// Performs one explicit DO `/v1/lease/heartbeat` check and returns the updated lease status
    /// without holding `self.lease` across network I/O.
    pub fn verify_lease(&self) -> Result<Option<CloudflareLeaseStatus>, PersistenceError> {
        let probe = {
            let guard = self.lease.lock().map_err(|_| PersistenceError::Malformed)?;
            guard.as_ref().map(LeaseHandle::probe)
        };
        match probe {
            Some(probe) => probe.check_now().map(Some),
            None => Ok(None),
        }
    }

    pub(crate) fn read_pack_infos(
        &self,
        ids: &[i64],
    ) -> Result<Vec<(PackInfo, Vec<u8>)>, PersistenceError> {
        self.timed_catalog(|| {
            self.catalog
                .with_read_tx(|tx| read_pack_rows_tx(tx, ids))
                .map_err(Into::into)
        })
    }

    pub(crate) fn fetch_whole_pack(
        &self,
        info: PackInfo,
    ) -> Result<PersistedPack, PersistenceError> {
        objects_read::fetch_whole_pack_impl(self, info)
    }

    pub(super) fn fetch_pack_range_raw(
        &self,
        info: PackInfo,
        offset: usize,
        len: usize,
    ) -> Result<Vec<u8>, PersistenceError> {
        objects_read::fetch_pack_range_raw_impl(self, info, offset, len)
    }
}

impl Drop for CloudflareStorage {
    fn drop(&mut self) {
        self.close();
    }
}

impl PackPersistence for CloudflareStorage {
    fn policy(&self) -> Result<StoragePolicy, PersistenceError> {
        if let Some(policy) = self.cached_policy.get() {
            return Ok(*policy);
        }
        let policy = self.timed_catalog(|| {
            self.catalog
                .with_read_tx(read_policy_tx)
                .map_err(Into::into)
        })?;
        let _ = self.cached_policy.set(policy);
        Ok(policy)
    }

    fn locate(
        &self,
        ids: &[ObjectId],
        out: &mut Vec<LocatedObject>,
    ) -> Result<(), PersistenceError> {
        out.clear();
        if ids.len() > READ_OBJECT_LIMIT {
            return Err(PersistenceError::Malformed);
        }
        self.timed_catalog(|| {
            self.catalog
                .with_read_tx(|tx| locate_tx(tx, ids, out))
                .map_err(Into::into)
        })
    }

    fn locate_chains(
        &self,
        roots: &[ObjectId],
        rows: &mut Vec<LocatedObject>,
        chains: &mut LocatedChains,
    ) -> Result<(), PersistenceError> {
        self.locate_chains_inner(roots, rows, chains, None)
    }

    fn locate_chains_each(
        &self,
        roots: &[ObjectId],
        rows: &mut Vec<LocatedObject>,
        chains: &mut LocatedChains,
        unpacked: &mut Vec<ObjectId>,
    ) -> Result<(), PersistenceError> {
        unpacked.clear();
        self.locate_chains_inner(roots, rows, chains, Some(unpacked))
    }

    fn batched_chain_reads(&self) -> bool {
        true
    }

    fn whole_pack_bytes(&self) -> usize {
        PACK_LIMIT
    }

    fn publication_bytes(&self) -> u64 {
        TRANSACTION_CANONICAL_BYTES_LIMIT
    }

    fn publication_pack_cost(
        &self,
        pack: &PublishedPack,
    ) -> Result<(usize, u64), PersistenceError> {
        Ok((1, pack.body().len() as u64))
    }

    fn read_packs(
        &self,
        ids: &[i64],
        out: &mut Vec<PersistedPack>,
    ) -> Result<(), PersistenceError> {
        out.clear();
        if ids.len() > READ_OBJECT_LIMIT || ids.iter().any(|id| *id <= 0) {
            return Err(PersistenceError::Malformed);
        }
        if ids.is_empty() {
            return Ok(());
        }
        if self.read_policy == CloudflareReadPolicy::Coordinated {
            check_not_closed(&self.closed)?;
        }
        let unique: Vec<i64> = ids
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let infos = self.read_pack_infos(&unique)?;
        if infos.len() != unique.len() {
            return Err(PersistenceError::Missing);
        }
        let total: usize = infos
            .iter()
            .try_fold(0usize, |acc, (i, _)| acc.checked_add(i.length))
            .ok_or(PersistenceError::from(BackendError::Capacity))?;
        if total > DEPENDENCY_PACK_CACHE_BYTES
            && !(unique.len() == 1 && total <= SINGLETON_PACK_LIMIT)
        {
            return Err(PersistenceError::from(BackendError::Capacity));
        }

        let mut results: Vec<Option<PersistedPack>> = vec![None; infos.len()];
        let mut misses: Vec<(usize, PackInfo)> = Vec::new();
        for (idx, (info, _)) in infos.iter().enumerate() {
            let hit_started = std::time::Instant::now();
            if let Some(bytes) = self.cache.get_whole(info.key.as_bytes(), info.length)? {
                let pack = PersistedPack::authenticate(*info, bytes)?;
                self.metrics.note_fg_cache_hit_whole();
                if let Some(used_bytes) = self.cache.mark_fg_use(info.key.as_bytes()) {
                    self.metrics.note_prefetched_pack_used(used_bytes);
                }
                self.metrics.record_fg_latency(hit_started.elapsed());
                results[idx] = Some(pack);
            } else {
                misses.push((idx, *info));
            }
        }
        if !misses.is_empty() {
            let fetched = objects_read::fetch_whole_packs_parallel(self, &misses)?;
            for (idx, pack) in fetched {
                results[idx] = Some(pack);
            }
        }
        for item in results {
            out.push(item.ok_or(PersistenceError::Missing)?);
        }
        Ok(())
    }

    fn read_groups(
        &self,
        reads: &[GroupRead],
        out: &mut Vec<GroupReadAnswer>,
    ) -> Result<(), PersistenceError> {
        out.clear();
        let mut answers = Vec::new();
        self.read_groups_classified(reads, &mut answers)?;
        for item in answers {
            out.push(item?);
        }
        Ok(())
    }

    fn read_groups_classified(
        &self,
        reads: &[GroupRead],
        out: &mut Vec<Result<GroupReadAnswer, PersistenceError>>,
    ) -> Result<(), PersistenceError> {
        out.clear();
        if reads.is_empty() {
            return Ok(());
        }
        if self.read_policy == CloudflareReadPolicy::Coordinated {
            check_not_closed(&self.closed)?;
        }
        let mut bytes: usize = 0;
        for read in reads {
            let req = if read.ranges.is_empty() {
                Some(read.pack.length)
            } else {
                read.ranges
                    .iter()
                    .try_fold(0usize, |sum, r| sum.checked_add(r.length))
            };
            bytes = req
                .and_then(|n| bytes.checked_add(n))
                .filter(|total| *total <= DEPENDENCY_PACK_CACHE_BYTES)
                .ok_or(PersistenceError::Malformed)?;
        }

        let mut answers: Vec<Option<Result<GroupReadAnswer, PersistenceError>>> =
            (0..reads.len()).map(|_| None).collect();
        let mut tasks: Vec<(usize, GroupRead)> = Vec::new();

        for (idx, read) in reads.iter().enumerate() {
            let hit_started = std::time::Instant::now();
            if read.ranges.is_empty() {
                if let Some(cached) = self
                    .cache
                    .get_whole(read.pack.key.as_bytes(), read.pack.length)?
                {
                    match PersistedPack::authenticate(read.pack, cached) {
                        Ok(pack) => {
                            self.metrics.note_fg_cache_hit_whole();
                            if let Some(used_bytes) =
                                self.cache.mark_fg_use(read.pack.key.as_bytes())
                            {
                                self.metrics.note_prefetched_pack_used(used_bytes);
                            }
                            self.metrics.record_fg_latency(hit_started.elapsed());
                            answers[idx] = Some(Ok(GroupReadAnswer::Whole(pack)));
                        }
                        Err(e) => {
                            answers[idx] = Some(Err(e));
                        }
                    }
                    continue;
                }
            } else if let Some(hit) =
                self.cache
                    .get_ranges(read.pack.key.as_bytes(), read.pack.length, &read.ranges)?
            {
                self.metrics.note_fg_cache_hit_range();
                if let Some(used_bytes) = self.cache.mark_fg_use(read.pack.key.as_bytes()) {
                    self.metrics.note_prefetched_pack_used(used_bytes);
                }
                self.metrics.record_fg_latency(hit_started.elapsed());
                answers[idx] = Some(Ok(GroupReadAnswer::Ranges(hit)));
                continue;
            }
            tasks.push((idx, read.clone()));
        }

        if !tasks.is_empty() {
            let fetched = objects_read::fetch_group_reads_parallel(self, &tasks)?;
            for (idx, res) in fetched {
                answers[idx] = Some(res);
            }
        }
        for ans in answers {
            out.push(ans.unwrap_or(Err(PersistenceError::Missing)));
        }
        Ok(())
    }

    fn read_pack_selection(
        &self,
        id: i64,
        plan: &mut dyn PackReadPlan,
    ) -> Result<PersistedPackRead, PersistenceError> {
        if id <= 0 {
            return Err(PersistenceError::Malformed);
        }
        let infos = self.read_pack_infos(&[id])?;
        let (info, _) = infos.into_iter().next().ok_or(PersistenceError::Missing)?;
        let pack = self.fetch_whole_pack(info)?;
        let bytes = pack.body();
        PersistedPackRead::acquire(info, plan, &mut |offset: usize, dst: &mut [u8]| {
            let end = offset
                .checked_add(dst.len())
                .ok_or(PersistenceError::Malformed)?;
            let slice = bytes.get(offset..end).ok_or(PersistenceError::Malformed)?;
            dst.copy_from_slice(slice);
            Ok(())
        })
    }

    fn read_scoped_pack(
        &self,
        id: i64,
        plan: &mut dyn PackReadPlan,
    ) -> Result<AcquiredPackRead, PersistenceError> {
        objects_read::read_scoped_pack_impl(self, id, plan)
    }

    fn inode_values(
        &self,
        ordinals: &[u32],
        out: &mut Vec<InodeValueRow>,
    ) -> Result<(), PersistenceError> {
        out.clear();
        if ordinals.len() > READ_OBJECT_LIMIT {
            return Err(PersistenceError::Malformed);
        }
        self.timed_catalog(|| {
            self.catalog
                .with_read_tx(|tx| inode_values_tx(tx, ordinals, out))
                .map_err(Into::into)
        })
    }

    fn signatures(&self, out: &mut Vec<SignatureRow>) -> Result<(), PersistenceError> {
        out.clear();
        self.timed_catalog(|| {
            self.catalog
                .with_read_tx(|tx| signatures_tx(tx, out))
                .map_err(Into::into)
        })
    }

    fn reserve(&self, request: Reserve) -> Result<Reserved, PersistenceError> {
        if request.packs == 0 && request.ordinals == 0 {
            if let Ok(pre) = self.pre_reserved.lock() {
                if pre.rem_packs > 0 && pre.rem_ordinals > 0 {
                    return Ok(Reserved {
                        first_pack_id: pre.next_pack_id,
                        first_ordinal: pre.next_ordinal,
                    });
                }
            }
            let (first_pack_id, first_ordinal) = self
                .catalog
                .with_read_tx(|tx| {
                    tx.query_row(
                        "SELECT next_pack_id, next_ordinal FROM store_policy WHERE id = 1",
                        [],
                        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
                    )
                    .map_err(rows::error)
                })
                .map_err(PersistenceError::from)?;
            return Ok(Reserved {
                first_pack_id,
                first_ordinal: u32::try_from(first_ordinal)
                    .map_err(|_| PersistenceError::from(BackendError::Capacity))?,
            });
        }
        if let Ok(mut pre) = self.pre_reserved.lock() {
            if request.packs <= pre.rem_packs && request.ordinals <= pre.rem_ordinals {
                let first_pack_id = pre.next_pack_id;
                let first_ordinal = pre.next_ordinal;
                pre.next_pack_id += request.packs as i64;
                pre.rem_packs -= request.packs;
                pre.next_ordinal += request.ordinals as u32;
                pre.rem_ordinals -= request.ordinals;
                return Ok(Reserved {
                    first_pack_id,
                    first_ordinal,
                });
            }
            if request.packs > pre.rem_packs {
                pre.rem_packs = 0;
                pre.next_pack_id = 0;
            }
            if request.ordinals > pre.rem_ordinals {
                pre.rem_ordinals = 0;
                pre.next_ordinal = 0;
            }
        }
        let body = JsonValue::object([
            ("packs", JsonValue::Int(request.packs as i64)),
            ("ordinals", JsonValue::Int(request.ordinals as i64)),
            ("catalog_incarnation", JsonValue::Int(self.incarnation)),
        ]);
        let reply = self
            .client
            .post_checked("/v1/reserve", &body)
            .map_err(DoError::into_persistence)?;
        if let Some(changes_val) = reply.get("change_entries") {
            let entries = parse_change_entries(changes_val).map_err(DoError::into_persistence)?;
            self.catalog
                .apply_piggybacked(&self.client, &entries)
                .map_err(PersistenceError::from)?;
        }
        let first_pack_id = reply
            .get_i64("first_pack_id")
            .ok_or(PersistenceError::Malformed)?;
        let first_ordinal_i64 = reply
            .get_i64("first_ordinal")
            .ok_or(PersistenceError::Malformed)?;
        let first_ordinal = u32::try_from(first_ordinal_i64)
            .map_err(|_| PersistenceError::from(BackendError::Capacity))?;
        Ok(Reserved {
            first_pack_id,
            first_ordinal,
        })
    }

    fn publish(&self, batch: &Publication) -> Result<Published, PersistenceError> {
        let token = self
            .lane_token
            .lock()
            .ok()
            .and_then(|g| g.as_ref().map(|(t, _)| t.clone()));
        let out = self.publish_with_lane(batch, token.as_deref())?;
        self.reclaim_released_ordinals(batch.release_ordinals);
        Ok(out)
    }

    fn publish_captured(&self, batch: &Publication) -> Result<Published, PersistenceError> {
        self.publish(batch)
    }

    fn publish_captured_tail(&self, batch: &Publication) -> Result<Published, PersistenceError> {
        self.publish(batch)
    }
}

impl CloudflareStorage {
    pub(crate) fn reclaim_released_ordinals(&self, release_ordinals: Option<(u32, usize)>) {
        let Some((first, count)) = release_ordinals else {
            return;
        };
        if count == 0 {
            return;
        }
        let Ok(count_u32) = u32::try_from(count) else {
            return;
        };
        let Some(end) = first.checked_add(count_u32) else {
            return;
        };
        if let Ok(mut pre) = self.pre_reserved.lock() {
            if (pre.rem_ordinals > 0 || pre.rem_packs > 0) && end == pre.next_ordinal {
                pre.next_ordinal = first;
                pre.rem_ordinals = pre.rem_ordinals.saturating_add(count);
            }
        }
    }

    pub(crate) fn publish_with_lane(
        &self,
        batch: &Publication,
        lane_token: Option<&str>,
    ) -> Result<Published, PersistenceError> {
        if batch.packs.is_empty()
            && batch.objects.is_empty()
            && batch.inode_values.is_empty()
            && batch.signatures.is_empty()
            && batch.release_ordinals.is_none()
        {
            return Ok(Published::default());
        }
        upload_packs_parallel(self, &batch.packs)?;
        let payloads = build_publish_waves(batch, self.incarnation, lane_token)?;
        let mut lost = Vec::new();
        for payload in payloads {
            let reply = self
                .client
                .post_checked("/v1/publish", &payload)
                .map_err(DoError::into_persistence)?;
            if let Some(changes_val) = reply.get("change_entries") {
                let entries =
                    parse_change_entries(changes_val).map_err(DoError::into_persistence)?;
                self.catalog
                    .apply_piggybacked(&self.client, &entries)
                    .map_err(PersistenceError::from)?;
            }
            lost.extend(parse_lost_ids(&reply)?);
        }
        Ok(Published { lost })
    }

    fn locate_chains_inner(
        &self,
        roots: &[ObjectId],
        rows_out: &mut Vec<LocatedObject>,
        chains: &mut LocatedChains,
        unpacked: Option<&mut Vec<ObjectId>>,
    ) -> Result<(), PersistenceError> {
        rows_out.clear();
        chains.chains.clear();
        chains.directories.clear();
        if roots.len() > READ_OBJECT_LIMIT {
            return Err(PersistenceError::Malformed);
        }
        if roots.is_empty() {
            return Ok(());
        }
        self.timed_catalog(|| {
            self.catalog
                .with_read_tx(|tx| {
                    let policy = match self.cached_policy.get() {
                        Some(p) => *p,
                        None => {
                            let p = read_policy_tx(tx)?;
                            let _ = self.cached_policy.set(p);
                            p
                        }
                    };
                    locate_chains_tx(
                        tx,
                        &policy,
                        &self.chain_packs,
                        self.incarnation,
                        roots,
                        rows_out,
                        chains,
                        unpacked,
                    )
                    .map_err(|e| match e {
                        PersistenceError::Missing => BackendError::Integrity,
                        PersistenceError::Malformed => BackendError::Integrity,
                        PersistenceError::Busy => BackendError::Busy,
                        PersistenceError::Uncertain => BackendError::Unknown,
                        _ => BackendError::Integrity,
                    })
                })
                .map_err(Into::into)
        })
    }
}

pub(crate) fn upload_packs_parallel(
    storage: &CloudflareStorage,
    packs: &[PublishedPack],
) -> Result<(), PersistenceError> {
    if packs.is_empty() {
        return Ok(());
    }
    if packs.len() == 1 {
        let pack = &packs[0];
        let key = pack_r2_key(&pack.info());
        let body = pack.body().as_slice();
        let r2 = &storage.r2;
        let r2_ops = &storage.r2_ops;
        let metrics = &storage.metrics;
        return std::thread::scope(|scope| {
            let spawned = std::thread::Builder::new()
                .name("layerfs-cf-r2".to_owned())
                .spawn_scoped(scope, move || {
                    r2_ops.fetch_add(1, Ordering::Relaxed);
                    let started = metrics.is_enabled().then(std::time::Instant::now);
                    let res = r2.put_bytes(&key, body).map_err(s3_to_persistence);
                    if let Some(t0) = started {
                        metrics.note_fg_put(body.len() as u64, t0.elapsed(), res.is_err());
                    }
                    res
                })
                .map_err(|_| PersistenceError::BackendUnavailable)?;
            storage
                .cache
                .put_pack(pack.info().key.as_bytes(), pack.body());
            spawned.join().map_err(|_| PersistenceError::Uncertain)?
        });
    }
    for chunk in packs.chunks(MAX_PARALLEL_R2) {
        std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(chunk.len());
            for pack in chunk {
                let key = pack_r2_key(&pack.info());
                let digest = *pack.info().key.as_bytes();
                let body = pack.body().as_slice();
                let r2 = &storage.r2;
                let cache = &storage.cache;
                let r2_ops = &storage.r2_ops;
                let metrics = &storage.metrics;
                let spawned = std::thread::Builder::new()
                    .name("layerfs-cf-r2".to_owned())
                    .spawn_scoped(scope, move || {
                        r2_ops.fetch_add(1, Ordering::Relaxed);
                        let started = metrics.is_enabled().then(std::time::Instant::now);
                        let res = r2.put_bytes(&key, body).map_err(s3_to_persistence);
                        if let Some(t0) = started {
                            metrics.note_fg_put(body.len() as u64, t0.elapsed(), res.is_err());
                        }
                        res?;
                        cache.put_pack(&digest, body);
                        Ok::<(), PersistenceError>(())
                    })
                    .map_err(|_| PersistenceError::BackendUnavailable)?;
                handles.push(spawned);
            }
            for h in handles {
                let res = h.join().map_err(|_| PersistenceError::Uncertain)?;
                res?;
            }
            Ok::<(), PersistenceError>(())
        })?;
    }
    Ok(())
}

pub(super) fn pack_r2_key(info: &PackInfo) -> String {
    format!("packs/{}", hex_encode(info.key.as_bytes()))
}

pub(crate) fn s3_to_persistence(err: RemoteError) -> PersistenceError {
    match err {
        RemoteError::Missing => PersistenceError::Missing,
        RemoteError::Invalid(_) | RemoteError::Integrity(_) => PersistenceError::Malformed,
        RemoteError::Unavailable(_)
        | RemoteError::Cancelled
        | RemoteError::Unsupported(_)
        | RemoteError::Local(_) => PersistenceError::BackendUnavailable,
        RemoteError::TooLarge { .. } => PersistenceError::from(BackendError::Capacity),
        RemoteError::Uncertain(_) | RemoteError::PartsLeft { .. } | RemoteError::Stopped => {
            PersistenceError::Uncertain
        }
        RemoteError::Refused { status, code } => match status {
            404 => PersistenceError::Missing,
            429 | 503 => PersistenceError::BackendUnavailable,
            500..=599 => PersistenceError::Uncertain,
            _ => PersistenceError::Refused {
                status: format!("R2 HTTP {status} {code}"),
            },
        },
    }
}
