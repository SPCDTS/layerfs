//! In-flight download coalescing, foreground priority signaling, and bounded
//! short-term pack range-coverage tracking for [`super::objects::CloudflareStorage`].

use super::read_metrics::ReadMetricsRecorder;
use layerfs_storage::port::PersistenceError;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Maximum concurrent entries tracked in the per-store singleflight table.
/// Past this bound, new fetches run directly without failing or dropping work.
pub(crate) const MAX_INFLIGHT_ENTRIES: usize = 128;

/// Maximum time a foreground waiter waits on an in-flight download before
/// safely falling back to its own R2 request.
pub(crate) const COALESCE_WAIT_TIMEOUT: Duration = Duration::from_millis(400);

/// Maximum entries retained in the short-term pack access/coverage tracker.
const MAX_TRACKED_PACKS: usize = 2048;

/// Quiet window after foreground R2 activity during which background prefetch
/// yields so first-read latency and 1-CPU containers are not contended.
const BG_YIELD_AFTER_FG_NS: u64 = 40_000_000; // 40 ms

/// Key identifying an immutable pack download within one `CloudflareStorage`.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct FlightKey {
    pub(crate) digest: [u8; 32],
    pub(crate) expected_len: usize,
}

#[derive(Debug)]
enum FlightState {
    InFlight,
    ReadyBytes(Arc<Vec<u8>>),
    ReadyDisk,
    CompletedNoCache,
    Failed,
}

#[derive(Debug)]
pub(crate) struct FlightSlot {
    state: Mutex<FlightState>,
    cvar: Condvar,
}

impl FlightSlot {
    fn new() -> Self {
        Self {
            state: Mutex::new(FlightState::InFlight),
            cvar: Condvar::new(),
        }
    }
}

pub(crate) enum JoinResult {
    /// Caller became the leader and must complete or fail via `LeaderGuard`.
    Leader(LeaderGuard),
    /// Caller joined an existing flight and received an `Arc` to wait on.
    Wait(Arc<FlightSlot>),
    /// In-flight table is at capacity; execute directly without coalescing.
    Bypass,
}

pub(crate) enum WaitOutcome {
    /// Verified whole-pack bytes held in memory (`<= PACK_LIMIT`).
    Bytes(Arc<Vec<u8>>),
    /// Verified pack persisted to local `PackCache` on disk.
    OnDisk,
    /// Leader failed/cancelled or closed; fall back cleanly.
    Fallback,
    /// Bounded wait timed out; fall back cleanly.
    Timeout,
    /// Storage handle closed (unmount abort).
    Aborted,
}

/// RAII guard ensuring an in-flight slot is ALWAYS resolved and waiters woken,
/// even if the leader returns early or unwinds on panic.
pub(crate) struct LeaderGuard {
    coordinator: Arc<InFlightCoordinator>,
    key: FlightKey,
    slot: Arc<FlightSlot>,
    finished: bool,
}

impl LeaderGuard {
    pub(crate) fn complete_bytes(mut self, bytes: Arc<Vec<u8>>) {
        self.finished = true;
        self.coordinator
            .finish_slot(&self.key, &self.slot, FlightState::ReadyBytes(bytes));
    }

    pub(crate) fn complete_disk(mut self) {
        self.finished = true;
        self.coordinator
            .finish_slot(&self.key, &self.slot, FlightState::ReadyDisk);
    }

    pub(crate) fn complete_no_cache(mut self) {
        self.finished = true;
        self.coordinator
            .finish_slot(&self.key, &self.slot, FlightState::CompletedNoCache);
    }

    pub(crate) fn fail(mut self) {
        self.finished = true;
        self.coordinator
            .finish_slot(&self.key, &self.slot, FlightState::Failed);
    }
}

impl Drop for LeaderGuard {
    fn drop(&mut self) {
        if !self.finished {
            self.coordinator
                .finish_slot(&self.key, &self.slot, FlightState::Failed);
        }
    }
}

/// Coordinates foreground and background pack downloads within one Store.
#[derive(Debug)]
pub(crate) struct InFlightCoordinator {
    slots: Mutex<HashMap<FlightKey, Arc<FlightSlot>>>,
    legacy_active: Mutex<HashMap<[u8; 32], (usize, usize)>>,
    closed: Arc<AtomicBool>,
    fg_active: AtomicUsize,
    start_epoch: Instant,
    last_fg_ns: AtomicU64,
    metrics: Arc<ReadMetricsRecorder>,
}

/// RAII guard for tracking uncoordinated / bypassed concurrent duplicate downloads.
pub(crate) struct ActiveDownloadGuard<'a> {
    coord: &'a InFlightCoordinator,
    digest: [u8; 32],
    is_prefetch: bool,
}

impl Drop for ActiveDownloadGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut map) = self.coord.legacy_active.lock() {
            if let Some((fg, pf)) = map.get_mut(&self.digest) {
                if self.is_prefetch {
                    *pf = pf.saturating_sub(1);
                } else {
                    *fg = fg.saturating_sub(1);
                }
                if *fg == 0 && *pf == 0 {
                    map.remove(&self.digest);
                }
            }
        }
    }
}

impl InFlightCoordinator {
    pub(crate) fn new(closed: Arc<AtomicBool>, metrics: Arc<ReadMetricsRecorder>) -> Self {
        Self {
            slots: Mutex::new(HashMap::new()),
            legacy_active: Mutex::new(HashMap::new()),
            closed,
            fg_active: AtomicUsize::new(0),
            start_epoch: Instant::now(),
            last_fg_ns: AtomicU64::new(0),
            metrics,
        }
    }

    pub(crate) fn track_uncoalesced_download(
        &self,
        digest: [u8; 32],
        is_prefetch: bool,
    ) -> ActiveDownloadGuard<'_> {
        if let Ok(mut map) = self.legacy_active.lock() {
            let entry = map.entry(digest).or_insert((0, 0));
            if entry.0 + entry.1 > 0 {
                let with_prefetch = is_prefetch || entry.1 > 0;
                self.metrics.note_concurrent_duplicate(with_prefetch);
            }
            if is_prefetch {
                entry.1 += 1;
            } else {
                entry.0 += 1;
            }
        }
        ActiveDownloadGuard {
            coord: self,
            digest,
            is_prefetch,
        }
    }

    pub(crate) fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    pub(crate) fn signal_close(&self) {
        self.closed.store(true, Ordering::Release);
        let active: Vec<Arc<FlightSlot>> = self
            .slots
            .lock()
            .map(|guard| guard.values().cloned().collect())
            .unwrap_or_default();
        for slot in active {
            // Acquire slot.state before notify_all so waiters between is_closed()
            // and cvar.wait_timeout never miss the abort signal.
            let _state = slot.state.lock();
            slot.cvar.notify_all();
        }
    }

    /// Marks foreground R2 activity start; returns RAII guard decrementing `fg_active`.
    pub(crate) fn enter_fg(&self) -> FgActivityGuard<'_> {
        self.fg_active.fetch_add(1, Ordering::AcqRel);
        let now_ns = self.start_epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        self.last_fg_ns.store(now_ns, Ordering::Release);
        FgActivityGuard { coord: self }
    }

    pub(crate) fn should_bg_yield(&self) -> bool {
        if self.is_closed() || self.fg_active.load(Ordering::Acquire) > 0 {
            return true;
        }
        let last = self.last_fg_ns.load(Ordering::Acquire);
        if last == 0 {
            return false;
        }
        let now = self.start_epoch.elapsed().as_nanos().min(u64::MAX as u128) as u64;
        now.saturating_sub(last) < BG_YIELD_AFTER_FG_NS
    }

    /// Tries to start or join a whole-pack flight for `key`.
    pub(crate) fn join_or_start(self: &Arc<Self>, key: FlightKey) -> JoinResult {
        let Ok(mut map) = self.slots.lock() else {
            return JoinResult::Bypass;
        };
        if let Some(existing) = map.get(&key) {
            return JoinResult::Wait(Arc::clone(existing));
        }
        if map.len() >= MAX_INFLIGHT_ENTRIES {
            return JoinResult::Bypass;
        }
        let slot = Arc::new(FlightSlot::new());
        map.insert(key, Arc::clone(&slot));
        self.metrics.note_inflight_count(map.len() as u64);
        JoinResult::Leader(LeaderGuard {
            coordinator: Arc::clone(self),
            key,
            slot,
            finished: false,
        })
    }

    /// Returns an active in-flight slot if one exists (used by foreground range reads
    /// to avoid duplicating an in-progress whole-pack download).
    pub(crate) fn find_active(&self, key: &FlightKey) -> Option<Arc<FlightSlot>> {
        let map = self.slots.lock().ok()?;
        map.get(key).cloned()
    }

    fn finish_slot(&self, key: &FlightKey, slot: &Arc<FlightSlot>, outcome: FlightState) {
        if let Ok(mut map) = self.slots.lock() {
            if let Some(cur) = map.get(key) {
                if Arc::ptr_eq(cur, slot) {
                    map.remove(key);
                }
            }
        }
        if let Ok(mut st) = slot.state.lock() {
            *st = outcome;
            slot.cvar.notify_all();
        }
    }

    /// Waits on `slot` up to `timeout` (or `self.closed`).
    pub(crate) fn wait_slot(&self, slot: &FlightSlot, timeout: Duration) -> WaitOutcome {
        let started = Instant::now();
        let deadline = started + timeout;
        let Ok(mut guard) = slot.state.lock() else {
            return WaitOutcome::Fallback;
        };
        let mut counted_wait = false;
        loop {
            if self.is_closed() {
                if counted_wait {
                    self.metrics.note_coalesced_wait_elapsed(started.elapsed());
                }
                return WaitOutcome::Aborted;
            }
            match &*guard {
                FlightState::ReadyBytes(bytes) => {
                    if counted_wait {
                        self.metrics.note_coalesced_wait_elapsed(started.elapsed());
                    }
                    return WaitOutcome::Bytes(Arc::clone(bytes));
                }
                FlightState::ReadyDisk => {
                    if counted_wait {
                        self.metrics.note_coalesced_wait_elapsed(started.elapsed());
                    }
                    return WaitOutcome::OnDisk;
                }
                FlightState::CompletedNoCache => {
                    if counted_wait {
                        self.metrics.note_coalesced_wait_elapsed(started.elapsed());
                    }
                    self.metrics.note_coalesced_fallback();
                    return WaitOutcome::Fallback;
                }
                FlightState::Failed => {
                    if counted_wait {
                        self.metrics.note_coalesced_wait_elapsed(started.elapsed());
                    }
                    self.metrics.note_coalesced_fallback();
                    return WaitOutcome::Fallback;
                }
                FlightState::InFlight => {
                    if !counted_wait {
                        self.metrics.note_coalesced_wait_start();
                        counted_wait = true;
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        self.metrics.note_coalesced_wait_elapsed(started.elapsed());
                        self.metrics.note_coalesced_timeout();
                        return WaitOutcome::Timeout;
                    }
                    let rem = deadline
                        .saturating_duration_since(now)
                        .min(Duration::from_millis(50));
                    match slot.cvar.wait_timeout(guard, rem) {
                        Ok((next_guard, _)) => guard = next_guard,
                        Err(_) => return WaitOutcome::Fallback,
                    }
                }
            }
        }
    }
}

pub(crate) struct FgActivityGuard<'a> {
    coord: &'a InFlightCoordinator,
}

impl Drop for FgActivityGuard<'_> {
    fn drop(&mut self) {
        let now_ns = self
            .coord
            .start_epoch
            .elapsed()
            .as_nanos()
            .min(u64::MAX as u128) as u64;
        self.coord.last_fg_ns.store(now_ns, Ordering::Release);
        self.coord.fg_active.fetch_sub(1, Ordering::AcqRel);
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct PackAccessEntry {
    access_count: u16,
    coverage_mask: u64,
}

/// Bounded LRU-like short-term tracker of ranged accesses per pack digest.
///
/// Used to distinguish sparse one-off reads (keep small Range GETs) from
/// repeated or high-coverage reads (promote to whole-pack fetch + `PackCache`).
#[derive(Debug, Default)]
pub(crate) struct PackAccessTracker {
    entries: HashMap<[u8; 32], PackAccessEntry>,
    order: VecDeque<[u8; 32]>,
}

impl PackAccessTracker {
    /// Records one request's coalesced spans on `digest` (pack length `pack_len`),
    /// returning `(new_access_count, prev_covered_bytes_est, new_covered_bytes_est)`.
    pub(crate) fn record_spans(
        &mut self,
        digest: [u8; 32],
        pack_len: usize,
        spans: &[(usize, usize)],
    ) -> (u16, usize, usize) {
        if pack_len == 0 {
            return (1, 0, 0);
        }
        let mut mask = 0u64;
        for &(start, end) in spans {
            let b0 = ((start as u128 * 64) / pack_len as u128).min(63) as u32;
            let b1 = (((end.saturating_sub(1)) as u128 * 64) / pack_len as u128).min(63) as u32;
            for bit in b0..=b1 {
                mask |= 1u64 << bit;
            }
        }

        if let Some(entry) = self.entries.get_mut(&digest) {
            let prev_est = (entry.coverage_mask.count_ones() as usize * pack_len).div_ceil(64);
            entry.access_count = entry.access_count.saturating_add(1);
            entry.coverage_mask |= mask;
            let covered_est = (entry.coverage_mask.count_ones() as usize * pack_len).div_ceil(64);
            return (entry.access_count, prev_est, covered_est);
        }

        if self.order.len() >= MAX_TRACKED_PACKS {
            if let Some(old) = self.order.pop_front() {
                self.entries.remove(&old);
            }
        }
        self.order.push_back(digest);
        let entry = PackAccessEntry {
            access_count: 1,
            coverage_mask: mask,
        };
        self.entries.insert(digest, entry);
        let covered_est = (entry.coverage_mask.count_ones() as usize * pack_len).div_ceil(64);
        (1, 0, covered_est)
    }

    pub(crate) fn invalidate(&mut self, digest: &[u8; 32]) {
        self.entries.remove(digest);
    }
}

/// Checks if a storage handle has been closed, returning `BackendUnavailable` if aborted.
#[inline]
pub(crate) fn check_not_closed(closed: &AtomicBool) -> Result<(), PersistenceError> {
    if closed.load(Ordering::Acquire) {
        Err(PersistenceError::BackendUnavailable)
    } else {
        Ok(())
    }
}
