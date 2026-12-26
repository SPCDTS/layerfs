//! One Workspace's opened read-only session and exact unknown-outcome custody.
use crate::store::{handle::Counts, PortError, ReadAdmissionError};
use layerfs_content::ObjectId;
use layerfs_history::{BranchId, BranchSnapshot, HistoryCatalog};
use layerfs_storage::{
    read::CapturedLocators, Diagnostics, KeptReads, ReadCache, Storage, StorageResult,
};
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Condvar, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

/// Maximum pooled `(StoreReader, KeptReads)` slots per `ReadSession`, matching
/// `LocalCatalog`'s 8 WAL reader connections.
pub(crate) const MAX_KEPT_SLOTS: usize = 8;

/// Optional factory creating additional derived `StoreReader` slots for
/// concurrent storage reads within one `ReadSession` (e.g. Cloudflare's
/// `derive_read_only()`, which shares the same `LocalCatalog`, `PackCache`,
/// `DoClient`, and `S3Client` with zero extra connections or round trips).
pub(crate) type ReaderSpawner = Arc<dyn Fn() -> StorageResult<StoreReader> + Send + Sync>;

pub struct StoreReader {
    pub(crate) storage: Storage,
    pub(super) history: Arc<dyn HistoryCatalog>,
    closed: Option<Box<dyn FnOnce() + Send>>,
    usable: Option<Box<dyn Fn() -> bool + Send + Sync>>,
    reopens: bool,
}
impl StoreReader {
    pub fn new(storage: Storage, history: Arc<dyn HistoryCatalog>) -> Self {
        Self {
            storage,
            history,
            closed: None,
            usable: None,
            reopens: false,
        }
    }
    /// Says that this reader's session reopens after a lost reply (a
    /// PostgreSQL reader): a read whose reply was lost on a connection this
    /// call did not open is read again on a new one in the same call
    /// (layerfs-project#283); one still uncertain fails only that read,
    /// and its session's next one runs on a new connection.
    pub fn reopening(mut self) -> Self {
        self.reopens = true;
        self
    }
    /// Says whether an idle reader can still serve before a mount takes it:
    /// a PostgreSQL reader whose connection closed or was quarantined, or
    /// (silent 30 s) does not answer, cannot.
    pub fn with_usable(mut self, usable: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        self.usable = Some(Box::new(usable));
        self
    }
    pub(super) fn usable(&self) -> bool {
        self.usable.as_ref().is_none_or(|usable| usable())
    }
    pub fn on_close(mut self, closed: impl FnOnce() + Send + 'static) -> Self {
        self.closed = Some(Box::new(closed));
        self
    }
}
impl Drop for StoreReader {
    fn drop(&mut self) {
        if let Some(closed) = self.closed.take() {
            closed();
        }
    }
}

struct ReaderSlot {
    reader: StoreReader,
    /// This slot's kept storage caches, reused across ordinary demands for as
    /// long as it stays within [`KeptReads::ORDINARY_BYTES`].
    cache: Option<KeptReads>,
    is_primary: bool,
}

struct Pool {
    slots: Vec<ReaderSlot>,
    history: Option<Arc<dyn HistoryCatalog>>,
    total_slots: usize,
    in_flight: usize,
    stopped: bool,
}

pub(crate) struct ReadSession {
    pub index: usize,
    reopens: bool,
    spawner: Option<ReaderSpawner>,
    pool: Mutex<Pool>,
    ready: Condvar,
    counts: Arc<Counts>,
    failure: OnceLock<Arc<PortError>>,
    pub requests: AtomicU64,
    pub wait_ns: AtomicU64,
}

struct SlotGuard<'a> {
    session: &'a ReadSession,
    slot: Option<ReaderSlot>,
}
impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.session
                .failure
                .get_or_init(|| Arc::new(PortError::Poisoned));
        }
        let Some(mut slot) = self.slot.take() else {
            return;
        };
        let mut to_drop = None;
        {
            let mut pool = self.session.pool.lock().unwrap_or_else(|p| p.into_inner());
            pool.in_flight -= 1;
            let quarantined = self.session.failure.get().is_some();
            if pool.stopped && !quarantined {
                slot.cache = None;
                if slot.is_primary {
                    pool.slots.push(slot);
                } else {
                    pool.total_slots -= 1;
                    to_drop = Some(slot);
                }
            } else {
                pool.slots.push(slot);
            }
            if (pool.stopped && pool.in_flight == 0) || quarantined {
                self.session.ready.notify_all();
            } else {
                self.session.ready.notify_one();
            }
        }
        drop(to_drop);
    }
}

struct ReservationGuard<'a> {
    session: &'a ReadSession,
    active: bool,
}
impl Drop for ReservationGuard<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if std::thread::panicking() {
            self.session
                .failure
                .get_or_init(|| Arc::new(PortError::Poisoned));
        }
        let quarantined = self.session.failure.get().is_some();
        let mut pool = self.session.pool.lock().unwrap_or_else(|p| p.into_inner());
        pool.total_slots -= 1;
        pool.in_flight -= 1;
        if (pool.stopped && pool.in_flight == 0) || quarantined {
            self.session.ready.notify_all();
        } else {
            self.session.ready.notify_one();
        }
    }
}

struct HistoryGuard<'a>(&'a ReadSession);
impl Drop for HistoryGuard<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.failure.get_or_init(|| Arc::new(PortError::Poisoned));
        }
        let quarantined = self.0.failure.get().is_some();
        let mut pool = self.0.pool.lock().unwrap_or_else(|p| p.into_inner());
        pool.in_flight -= 1;
        if (pool.stopped && pool.in_flight == 0) || quarantined {
            self.0.ready.notify_all();
        }
    }
}

fn is_explicit_oversized(budget: usize) -> bool {
    budget != usize::MAX && budget > KeptReads::ORDINARY_BYTES
}

impl ReadSession {
    pub fn new(index: usize, reader: StoreReader, counts: Arc<Counts>) -> Self {
        Self::with_spawner(index, reader, counts, None)
    }
    pub fn with_spawner(
        index: usize,
        reader: StoreReader,
        counts: Arc<Counts>,
        spawner: Option<ReaderSpawner>,
    ) -> Self {
        let reopens = reader.reopens;
        let history = reader.history.clone();
        Self {
            index,
            reopens,
            spawner,
            pool: Mutex::new(Pool {
                slots: vec![ReaderSlot {
                    reader,
                    cache: None,
                    is_primary: true,
                }],
                history: Some(history),
                total_slots: 1,
                in_flight: 0,
                stopped: false,
            }),
            ready: Condvar::new(),
            counts,
            failure: OnceLock::new(),
            requests: AtomicU64::new(0),
            wait_ns: AtomicU64::new(0),
        }
    }
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Pool>, Arc<PortError>> {
        self.pool.lock().map_err(|_| {
            self.failure
                .get_or_init(|| Arc::new(PortError::Poisoned))
                .clone()
        })
    }
    fn record_wait(&self, waited: Duration) {
        layerfs_telemetry::timer::waits::add(
            layerfs_telemetry::timer::waits::Wait::ReadSession,
            waited,
        );
        self.wait_ns.fetch_add(
            waited.as_nanos().min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
    }
    fn checkout(&self) -> Result<SlotGuard<'_>, Arc<PortError>> {
        let before = Instant::now();
        let mut pool = self.lock()?;
        loop {
            if let Some(error) = self.failure.get() {
                self.record_wait(before.elapsed());
                return Err(error.clone());
            }
            if pool.stopped {
                self.record_wait(before.elapsed());
                return Err(Arc::new(PortError::ReadAdmission(
                    ReadAdmissionError::Stopped,
                )));
            }
            if let Some(slot) = pool.slots.pop() {
                pool.in_flight += 1;
                drop(pool);
                self.record_wait(before.elapsed());
                self.requests.fetch_add(1, Ordering::Relaxed);
                return Ok(SlotGuard {
                    session: self,
                    slot: Some(slot),
                });
            }
            if let Some(spawner) = &self.spawner {
                if pool.total_slots < MAX_KEPT_SLOTS {
                    pool.total_slots += 1;
                    pool.in_flight += 1;
                    let spawner = spawner.clone();
                    drop(pool);
                    let mut reservation = ReservationGuard {
                        session: self,
                        active: true,
                    };
                    let reader = spawner().map_err(|error| {
                        let error = Arc::new(PortError::Storage(error));
                        if uncertain(&error) && !self.reopens {
                            let first = self.failure.get_or_init(|| error).clone();
                            self.ready.notify_all();
                            first
                        } else {
                            error
                        }
                    })?;
                    reservation.active = false;
                    let guard = SlotGuard {
                        session: self,
                        slot: Some(ReaderSlot {
                            reader,
                            cache: None,
                            is_primary: false,
                        }),
                    };
                    self.record_wait(before.elapsed());
                    if let Some(error) = self.failure.get() {
                        return Err(error.clone());
                    }
                    let stopped = self.lock()?.stopped;
                    if stopped {
                        return Err(Arc::new(PortError::ReadAdmission(
                            ReadAdmissionError::Stopped,
                        )));
                    }
                    self.requests.fetch_add(1, Ordering::Relaxed);
                    return Ok(guard);
                }
            }
            pool = self.ready.wait(pool).map_err(|_| {
                self.failure
                    .get_or_init(|| Arc::new(PortError::Poisoned))
                    .clone()
            })?;
        }
    }

    fn attempt<T>(
        &self,
        call: impl FnOnce(&StoreReader, &mut Option<KeptReads>, &Counts) -> Result<T, PortError>,
    ) -> Result<T, Arc<PortError>> {
        let mut guard = self.checkout()?;
        let slot = guard.slot.as_mut().expect("checked-out slot present");
        let reopens = slot.reader.reopens;
        call(&slot.reader, &mut slot.cache, &self.counts).map_err(|error| {
            let error = Arc::new(error);
            if uncertain(&error) && !reopens {
                let first = self.failure.get_or_init(|| error).clone();
                self.ready.notify_all();
                first
            } else {
                error
            }
        })
    }

    fn attempt_history<T>(
        &self,
        call: impl FnOnce(&dyn HistoryCatalog) -> Result<T, PortError>,
    ) -> Result<T, Arc<PortError>> {
        let before = Instant::now();
        let history = {
            let mut pool = self.lock()?;
            self.record_wait(before.elapsed());
            if let Some(error) = self.failure.get() {
                return Err(error.clone());
            }
            if pool.stopped {
                return Err(Arc::new(PortError::ReadAdmission(
                    ReadAdmissionError::Stopped,
                )));
            }
            let history = pool
                .history
                .clone()
                .ok_or_else(|| Arc::new(PortError::ReadAdmission(ReadAdmissionError::Stopped)))?;
            pool.in_flight += 1;
            history
        };
        let _guard = HistoryGuard(self);
        self.requests.fetch_add(1, Ordering::Relaxed);
        call(history.as_ref()).map_err(|error| {
            let error = Arc::new(error);
            if uncertain(&error) && !self.reopens {
                let first = self.failure.get_or_init(|| error).clone();
                self.ready.notify_all();
                first
            } else {
                error
            }
        })
    }
    /// One object demand within `budget` canonical bytes, refused before
    /// any fetch otherwise (#272; `usize::MAX` for the Store's own bound).
    /// Explicit oversized demands (`budget != usize::MAX && budget >
    /// KeptReads::ORDINARY_BYTES`) bypass the slot's kept cache so reading a
    /// large asset leaves every warm cache slot intact.
    pub fn objects(
        &self,
        ids: &[ObjectId],
        captured: Option<&Arc<CapturedLocators>>,
        budget: usize,
    ) -> Result<Vec<Vec<u8>>, Arc<PortError>> {
        let bypass = is_explicit_oversized(budget);
        self.attempt(|handle, cache, counts| {
            counts.objects.fetch_add(1, Ordering::Relaxed);
            counts
                .object_ids
                .fetch_add(ids.len() as u64, Ordering::Relaxed);
            if bypass {
                return match captured {
                    Some(locators) => {
                        let mut scratch = KeptReads::new();
                        handle
                            .storage
                            .read_captured_kept(&mut scratch, ids, locators, budget)
                            .map_err(PortError::Storage)
                    }
                    None => handle
                        .storage
                        .reader()
                        .and_then(|reader| reader.read_objects_within(ids, budget))
                        .map_err(PortError::Storage),
                };
            }
            self.cached(cache, |cache| match (cache, captured) {
                (Some(cache), Some(locators)) => handle
                    .storage
                    .read_captured_kept(cache, ids, locators, budget),
                (Some(cache), None) => handle.storage.read_kept(cache, ids, budget),
                (None, _) => handle.storage.reader()?.read_objects_within(ids, budget),
            })
        })
    }
    /// Per-object results using the checked-out slot's ordinary kept pack cache.
    pub fn objects_each(
        &self,
        ids: &[ObjectId],
    ) -> Result<Vec<layerfs_storage::StorageResult<Vec<u8>>>, Arc<PortError>> {
        self.attempt(|handle, cache, counts| {
            counts.objects.fetch_add(1, Ordering::Relaxed);
            counts
                .object_ids
                .fetch_add(ids.len() as u64, Ordering::Relaxed);
            self.cached(cache, |cache| match cache {
                Some(cache) => handle.storage.read_each_kept(cache, ids),
                None => handle.storage.reader()?.read_objects_each(ids),
            })
        })
    }
    /// [`Self::objects`] through a caller's caches; the slot is checked out
    /// for this one demand only.
    pub fn objects_with(
        &self,
        cache: &mut ReadCache,
        ids: &[ObjectId],
        budget: usize,
    ) -> Result<Vec<Vec<u8>>, Arc<PortError>> {
        self.attempt(|handle, _, counts| {
            counts.objects.fetch_add(1, Ordering::Relaxed);
            counts
                .object_ids
                .fetch_add(ids.len() as u64, Ordering::Relaxed);
            handle
                .storage
                .read_with(cache, ids, budget)
                .map_err(PortError::Storage)
        })
    }
    /// Canonical lengths of `ids` from one authoritative locate, no body
    /// fetched (#272); `None` when one is absent. It needs no kept cache.
    pub fn canonical_lengths(
        &self,
        ids: &[ObjectId],
    ) -> Result<Option<Vec<usize>>, Arc<PortError>> {
        self.attempt(|handle, _, _| {
            handle
                .storage
                .canonical_lengths(ids)
                .map_err(PortError::Storage)
        })
    }
    /// [`Self::objects_with`] with each object's own result (#818 H5): one
    /// demand, as the batched read makes it (`Storage::read_each_with`).
    pub fn objects_each_with(
        &self,
        cache: &mut ReadCache,
        ids: &[ObjectId],
    ) -> Result<Vec<layerfs_storage::StorageResult<Vec<u8>>>, Arc<PortError>> {
        self.attempt(|handle, _, counts| {
            counts.objects.fetch_add(1, Ordering::Relaxed);
            counts
                .object_ids
                .fetch_add(ids.len() as u64, Ordering::Relaxed);
            handle
                .storage
                .read_each_with(cache, ids)
                .map_err(PortError::Storage)
        })
    }
    /// [`Self::lengths_with`] with each file's own result (#818 H6): one
    /// demand (`Storage::lengths_each_with`).
    pub fn lengths_each_with(
        &self,
        cache: &mut ReadCache,
        ids: &[ObjectId],
    ) -> Result<Vec<layerfs_storage::StorageResult<u64>>, Arc<PortError>> {
        self.attempt(|handle, _, counts| {
            counts.lengths.fetch_add(1, Ordering::Relaxed);
            counts
                .length_ids
                .fetch_add(ids.len() as u64, Ordering::Relaxed);
            handle
                .storage
                .lengths_each_with(cache, ids)
                .map_err(PortError::Storage)
        })
    }
    /// [`Self::file_lengths`] through a caller's caches (#818 R4); the slot
    /// is checked out for this one demand only.
    pub fn lengths_with(
        &self,
        cache: &mut ReadCache,
        ids: &[ObjectId],
    ) -> Result<Vec<u64>, Arc<PortError>> {
        self.attempt(|handle, _, counts| {
            counts.lengths.fetch_add(1, Ordering::Relaxed);
            counts
                .length_ids
                .fetch_add(ids.len() as u64, Ordering::Relaxed);
            handle
                .storage
                .lengths_with(cache, ids)
                .map_err(PortError::Storage)
        })
    }
    pub fn file_lengths(&self, ids: &[ObjectId]) -> Result<Vec<u64>, Arc<PortError>> {
        self.attempt(|handle, cache, counts| {
            counts.lengths.fetch_add(1, Ordering::Relaxed);
            counts
                .length_ids
                .fetch_add(ids.len() as u64, Ordering::Relaxed);
            self.cached(cache, |cache| match cache {
                Some(cache) => handle.storage.lengths_kept(cache, ids),
                None => handle.storage.reader()?.file_lengths(ids),
            })
        })
    }
    /// One demand through this slot's kept caches. Each Workspace reader slot
    /// keeps one [`KeptReads`] across its demands so later demands reuse pack
    /// bodies, decoded groups and pooled values. It is kept only after a
    /// demand that succeeded and left at most [`KeptReads::ORDINARY_BYTES`]
    /// (3 MiB); otherwise only *this* slot's cache is dropped without wiping
    /// any other warm pooled slot. Session 0 is the Store's control reader
    /// (`ReadSet::new`), which keeps none.
    fn cached<T>(
        &self,
        slot: &mut Option<KeptReads>,
        read: impl FnOnce(Option<&mut KeptReads>) -> layerfs_storage::StorageResult<T>,
    ) -> Result<T, PortError> {
        if self.index == 0 {
            return read(None).map_err(PortError::Storage);
        }
        let cache = slot.get_or_insert_with(KeptReads::new);
        let result = read(Some(&mut *cache));
        if result.is_err() || cache.retained_bytes() > KeptReads::ORDINARY_BYTES {
            *slot = None;
        }
        result.map_err(PortError::Storage)
    }
    /// One Branch's snapshot with its project's name, in one read (#768).
    pub fn snapshot(
        &self,
        branch: BranchId,
    ) -> Result<Option<(BranchSnapshot, layerfs_history::HistoryName)>, Arc<PortError>> {
        self.attempt_history(|history| {
            history
                .branch_snapshot_with_stack_name(branch)
                .map_err(PortError::History)
        })
    }
    /// The snapshot of a Branch found by its project's name and its own,
    /// in one read (#64).
    pub fn snapshot_named(
        &self,
        project: &layerfs_history::HistoryName,
        branch: &layerfs_history::HistoryName,
    ) -> Result<layerfs_history::NamedSnapshot, Arc<PortError>> {
        self.attempt_history(|history| {
            history
                .branch_snapshot_named(project, branch)
                .map_err(PortError::History)
        })
    }
    /// One lookup in this reader's read-only history.
    pub fn published<T>(
        &self,
        lookup: impl FnOnce(&dyn HistoryCatalog) -> layerfs_history::HistoryResult<T>,
    ) -> Result<T, Arc<PortError>> {
        self.attempt_history(|history| lookup(history).map_err(PortError::History))
    }
    pub fn close(&self) -> Result<(), Arc<PortError>> {
        self.release().map(drop)
    }
    /// Closes this session, waits for any in-flight reads to finish, drops
    /// derived extra slots outside the lock, and hands back the primary reader.
    /// A failed or poisoned session keeps its cause and gives none.
    pub fn release(&self) -> Result<Option<StoreReader>, Arc<PortError>> {
        let (primary, extras) = {
            let mut pool = self.lock()?;
            pool.stopped = true;
            self.ready.notify_all();
            while pool.in_flight > 0 {
                pool = self.ready.wait(pool).map_err(|_| {
                    self.failure
                        .get_or_init(|| Arc::new(PortError::Poisoned))
                        .clone()
                })?;
            }
            if let Some(cause) = self.failure.get() {
                return Err(cause.clone());
            }
            pool.history = None;
            let mut primary = None;
            let mut extras = Vec::new();
            for mut slot in pool.slots.drain(..) {
                slot.cache = None;
                if slot.is_primary {
                    primary = Some(slot.reader);
                } else {
                    extras.push(slot.reader);
                }
            }
            pool.total_slots = 0;
            (primary, extras)
        };
        drop(extras);
        Ok(primary)
    }
    pub fn quarantined(&self) -> bool {
        self.failure.get().is_some() || self.pool.is_poisoned()
    }
    pub fn failure(&self) -> Option<Arc<PortError>> {
        self.failure.get().cloned().or_else(|| {
            self.pool.is_poisoned().then(|| {
                self.failure
                    .get_or_init(|| Arc::new(PortError::Poisoned))
                    .clone()
            })
        })
    }
    pub fn diagnostics(&self) -> Option<Diagnostics> {
        let pool = self.pool.try_lock().ok()?;
        pool.slots
            .iter()
            .find(|slot| slot.is_primary)
            .or_else(|| pool.slots.first())
            .map(|slot| slot.reader.storage.diagnostics())
    }
}
fn uncertain(error: &PortError) -> bool {
    match error {
        PortError::Storage(error) => error.is_unknown_outcome(),
        PortError::History(error) => error.unknown(),
        PortError::Poisoned => true,
        _ => false,
    }
}
