//! Local NVMe/disk pack cache at `<cache_dir>/cloudflare/<store_hash>/packs/<digest[0..2]>/<digest>.pack`.
use super::pack_attribution::{PackCacheMetricsSnapshot, PackCacheStats, PackOrigin};
use layerfs_storage::port::{PackRange, PersistenceError};
use nix::sys::statvfs::statvfs;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::UNIX_EPOCH;

const WAL_HEADROOM_BYTES: u64 = 128 * 1024 * 1024;
const MAX_OPEN_FDS: usize = 32;
const STREAM_BUF_BYTES: usize = 64 * 1024;
const MAX_EVICTION_LOG: usize = 2048;
static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StreamPutOutcome {
    Admitted,
    AlreadyCached,
    SkippedBudget,
    IntegrityRejected,
    IoFailed,
}

enum PrepareSlot {
    Ready(PathBuf, PathBuf),
    AlreadyCached,
    SkippedBudget,
}

#[derive(Debug)]
pub(crate) struct CachedFile {
    file: File,
    len: u64,
}

impl CachedFile {
    pub(crate) fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> io::Result<()> {
        self.file.read_exact_at(buf, offset)
    }
}

#[derive(Debug)]
struct OpenFdEntry {
    digest: [u8; 32],
    file: Arc<CachedFile>,
    last_used: u64,
}

#[derive(Debug)]
struct LruNode {
    digest: [u8; 32],
    prev: Option<usize>,
    next: Option<usize>,
}

#[derive(Debug, Clone, Copy)]
struct CacheEntry {
    size: u64,
    slot: usize,
    prefetched: bool,
    used_by_fg: bool,
}

#[derive(Debug)]
struct CacheIndex {
    entries: HashMap<[u8; 32], CacheEntry>,
    slots: Vec<Option<LruNode>>,
    free_slots: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    pinned: HashMap<[u8; 32], usize>,
    total_bytes: u64,
    open_fds: Vec<OpenFdEntry>,
    fd_tick: u64,
    evicted: VecDeque<[u8; 32]>,
}

impl CacheIndex {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            slots: Vec::new(),
            free_slots: Vec::new(),
            head: None,
            tail: None,
            pinned: HashMap::new(),
            total_bytes: 0,
            open_fds: Vec::with_capacity(MAX_OPEN_FDS),
            fd_tick: 0,
            evicted: VecDeque::new(),
        }
    }

    fn note_evicted(&mut self, digest: [u8; 32]) {
        if self.evicted.len() >= MAX_EVICTION_LOG {
            self.evicted.pop_front();
        }
        self.evicted.push_back(digest);
    }

    fn unlink_slot(&mut self, slot: usize) {
        let Some(node) = self.slots[slot].as_ref() else {
            return;
        };
        let prev = node.prev;
        let next = node.next;
        match prev {
            Some(p) => {
                if let Some(pnode) = self.slots[p].as_mut() {
                    pnode.next = next;
                }
            }
            None => self.head = next,
        }
        match next {
            Some(n) => {
                if let Some(nnode) = self.slots[n].as_mut() {
                    nnode.prev = prev;
                }
            }
            None => self.tail = prev,
        }
        if let Some(node) = self.slots[slot].as_mut() {
            node.prev = None;
            node.next = None;
        }
    }

    fn push_back_slot(&mut self, slot: usize) {
        let prev_tail = self.tail;
        if let Some(node) = self.slots[slot].as_mut() {
            node.prev = prev_tail;
            node.next = None;
        }
        match prev_tail {
            Some(t) => {
                if let Some(tnode) = self.slots[t].as_mut() {
                    tnode.next = Some(slot);
                }
            }
            None => self.head = Some(slot),
        }
        self.tail = Some(slot);
    }

    fn alloc_slot(&mut self, digest: [u8; 32]) -> usize {
        let node = LruNode {
            digest,
            prev: None,
            next: None,
        };
        if let Some(slot) = self.free_slots.pop() {
            self.slots[slot] = Some(node);
            slot
        } else {
            let slot = self.slots.len();
            self.slots.push(Some(node));
            slot
        }
    }

    fn free_slot(&mut self, slot: usize) {
        self.unlink_slot(slot);
        self.slots[slot] = None;
        self.free_slots.push(slot);
    }

    fn touch(&mut self, digest: &[u8; 32]) {
        let Some(entry) = self.entries.get(digest) else {
            return;
        };
        let slot = entry.slot;
        if self.tail == Some(slot) {
            return;
        }
        self.unlink_slot(slot);
        self.push_back_slot(slot);
    }

    fn record_insert(&mut self, digest: [u8; 32], size: u64) {
        self.record_insert_with_origin(digest, size, false);
    }

    fn record_insert_with_origin(&mut self, digest: [u8; 32], size: u64, prefetched: bool) {
        if let Some(existing) = self.entries.get_mut(&digest) {
            let prev_size = existing.size;
            let slot = existing.slot;
            existing.size = size;
            if !prefetched {
                existing.prefetched = false;
            }
            self.total_bytes = self
                .total_bytes
                .saturating_sub(prev_size)
                .saturating_add(size);
            if self.tail != Some(slot) {
                self.unlink_slot(slot);
                self.push_back_slot(slot);
            }
            return;
        }
        let slot = self.alloc_slot(digest);
        self.push_back_slot(slot);
        self.entries.insert(
            digest,
            CacheEntry {
                size,
                slot,
                prefetched,
                used_by_fg: false,
            },
        );
        self.total_bytes = self.total_bytes.saturating_add(size);
    }

    fn mark_fg_use(&mut self, digest: &[u8; 32]) -> Option<u64> {
        let entry = self.entries.get_mut(digest)?;
        if entry.prefetched && !entry.used_by_fg {
            entry.used_by_fg = true;
            return Some(entry.size);
        }
        None
    }

    fn remove_open_fd(&mut self, digest: &[u8; 32]) {
        if let Some(pos) = self.open_fds.iter().position(|e| &e.digest == digest) {
            self.open_fds.swap_remove(pos);
        }
    }

    fn get_open_fd(&mut self, digest: &[u8; 32]) -> Option<Arc<CachedFile>> {
        let pos = self.open_fds.iter().position(|e| &e.digest == digest)?;
        self.fd_tick = self.fd_tick.wrapping_add(1);
        self.open_fds[pos].last_used = self.fd_tick;
        let file = Arc::clone(&self.open_fds[pos].file);
        self.touch(digest);
        Some(file)
    }

    fn insert_open_fd(&mut self, digest: [u8; 32], file: Arc<CachedFile>) {
        self.fd_tick = self.fd_tick.wrapping_add(1);
        if let Some(entry) = self.open_fds.iter_mut().find(|e| e.digest == digest) {
            entry.file = file;
            entry.last_used = self.fd_tick;
            return;
        }
        if self.open_fds.len() >= MAX_OPEN_FDS {
            if let Some((evict_pos, _)) = self
                .open_fds
                .iter()
                .enumerate()
                .min_by_key(|(_, e)| e.last_used)
            {
                self.open_fds.swap_remove(evict_pos);
            }
        }
        self.open_fds.push(OpenFdEntry {
            digest,
            file,
            last_used: self.fd_tick,
        });
    }

    fn remove_entry(&mut self, digest: &[u8; 32]) {
        self.remove_open_fd(digest);
        if let Some(entry) = self.entries.remove(digest) {
            self.total_bytes = self.total_bytes.saturating_sub(entry.size);
            self.free_slot(entry.slot);
            self.note_evicted(*digest);
        }
    }

    fn pop_evictable(&mut self) -> Option<([u8; 32], u64)> {
        let mut cursor = self.head;
        while let Some(slot) = cursor {
            let Some(node) = self.slots[slot].as_ref() else {
                break;
            };
            let digest = node.digest;
            let next = node.next;
            if !self.pinned.contains_key(&digest) {
                let size = self.entries.get(&digest).map_or(0, |e| e.size);
                self.remove_entry(&digest);
                return Some((digest, size));
            }
            cursor = next;
        }
        None
    }
}

#[derive(Debug)]
pub(crate) struct PackCache {
    packs_dir: PathBuf,
    configured_max_bytes: u64,
    index: Mutex<CacheIndex>,
    stats: PackCacheStats,
}

impl PackCache {
    pub(crate) fn open(
        store_dir: &Path,
        configured_max_bytes: u64,
    ) -> Result<Self, PersistenceError> {
        Self::open_with_metrics(store_dir, configured_max_bytes, false)
    }

    pub(crate) fn open_with_metrics(
        store_dir: &Path,
        configured_max_bytes: u64,
        metrics_enabled: bool,
    ) -> Result<Self, PersistenceError> {
        let packs_dir = store_dir.join("packs");
        fs::create_dir_all(&packs_dir).map_err(|_| PersistenceError::BackendUnavailable)?;
        let cache = Self {
            packs_dir,
            configured_max_bytes,
            index: Mutex::new(CacheIndex::new()),
            stats: PackCacheStats::new(metrics_enabled),
        };
        cache.scan_existing();
        Ok(cache)
    }

    pub(crate) fn set_metrics_enabled(&self, enabled: bool) {
        self.stats.set_enabled(enabled);
    }

    pub(crate) fn reset_metrics(&self) {
        self.stats.reset();
    }

    pub(crate) fn metrics_snapshot(&self) -> PackCacheMetricsSnapshot {
        if !self.stats.enabled() {
            return PackCacheMetricsSnapshot::default();
        }
        let (resident_bytes, resident_packs) = self
            .index
            .lock()
            .map_or((0, 0), |i| (i.total_bytes, i.entries.len() as u64));
        self.stats.snapshot(resident_bytes, resident_packs)
    }

    pub(crate) fn mark_fg_read_range(
        &self,
        digest: &[u8; 32],
        pack_len: usize,
        offset: usize,
        len: usize,
    ) {
        self.stats.record_handle_read(digest, pack_len, offset, len);
    }

    fn pack_path(&self, digest: &[u8; 32]) -> PathBuf {
        let rel = pack_rel_path(digest);
        let rel_str = std::str::from_utf8(&rel).expect("ascii hex path");
        self.packs_dir.join(rel_str)
    }

    fn scan_existing(&self) {
        let mut found: Vec<(u128, [u8; 32], u64)> = Vec::new();
        let Ok(shards) = fs::read_dir(&self.packs_dir) else {
            return;
        };
        for shard in shards.flatten() {
            let shard_path = shard.path();
            if !shard_path.is_dir() {
                continue;
            }
            let Ok(files) = fs::read_dir(&shard_path) else {
                continue;
            };
            for entry in files.flatten() {
                let path = entry.path();
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.contains(".part.") {
                    let _ = fs::remove_file(&path);
                    continue;
                }
                let Some(stem) = name.strip_suffix(".pack") else {
                    continue;
                };
                let Some(raw) = super::codec::hex_decode(stem) else {
                    continue;
                };
                let Ok(digest) = <[u8; 32]>::try_from(raw) else {
                    continue;
                };
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if !meta.is_file() {
                    continue;
                }
                let mtime_ns = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_nanos());
                found.push((mtime_ns, digest, meta.len()));
            }
        }
        found.sort_by_key(|(m, _, _)| *m);
        if let Ok(mut idx) = self.index.lock() {
            for (_, digest, size) in &found {
                idx.record_insert(*digest, *size);
            }
        }
        for (_, digest, size) in found {
            self.stats
                .record_insert(digest, PackOrigin::PreExisting, size);
        }
    }

    pub(crate) fn effective_budget_bytes(&self) -> (u64, u64) {
        let Ok(st) = statvfs(&self.packs_dir) else {
            return (self.configured_max_bytes, u64::MAX);
        };
        #[allow(clippy::unnecessary_cast)]
        let avail = (st.fragment_size() as u64).saturating_mul(st.blocks_available() as u64);
        let cap = self.configured_max_bytes.min(avail / 4);
        (cap, avail)
    }

    pub(crate) fn can_cache_len(&self, len: usize) -> bool {
        if self.configured_max_bytes == 0 || len == 0 {
            return false;
        }
        let (budget, avail) = self.effective_budget_bytes();
        avail >= WAL_HEADROOM_BYTES && budget >= len as u64
    }

    pub(crate) fn has_pack(&self, digest: &[u8; 32]) -> bool {
        if let Ok(idx) = self.index.lock() {
            if idx.entries.contains_key(digest) {
                return true;
            }
        }
        self.pack_path(digest).is_file()
    }

    pub(crate) fn pin_packs(&self, digests: &[[u8; 32]]) {
        if digests.is_empty() {
            return;
        }
        if let Ok(mut idx) = self.index.lock() {
            for d in digests {
                *idx.pinned.entry(*d).or_insert(0) += 1;
            }
        }
    }

    pub(crate) fn unpin_all(&self) {
        if let Ok(mut idx) = self.index.lock() {
            idx.pinned.clear();
        }
    }

    pub(crate) fn invalidate_open_fd(&self, digest: &[u8; 32]) {
        if let Ok(mut idx) = self.index.lock() {
            idx.remove_open_fd(digest);
        }
    }

    fn get_cached_file(
        &self,
        digest: &[u8; 32],
        min_len: Option<usize>,
        exact_len: Option<usize>,
    ) -> Option<Arc<CachedFile>> {
        if let Ok(mut idx) = self.index.lock() {
            if let Some(cached) = idx.get_open_fd(digest) {
                let len_ok = exact_len.is_none_or(|exp| cached.len as usize == exp)
                    && min_len.is_none_or(|min| cached.len as usize >= min);
                if len_ok {
                    return Some(cached);
                }
                idx.remove_entry(digest);
                drop(idx);
                self.stats.record_removal(digest);
                let _ = fs::remove_file(self.pack_path(digest));
                return None;
            }
        }

        let path = self.pack_path(digest);
        let file = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if let Ok(mut idx) = self.index.lock() {
                    idx.remove_entry(digest);
                }
                self.stats.record_removal(digest);
                return None;
            }
            Err(_) => return None,
        };
        let Ok(meta) = file.metadata() else {
            return None;
        };
        let file_len = meta.len();
        let len_ok = exact_len.is_none_or(|exp| file_len as usize == exp)
            && min_len.is_none_or(|min| file_len as usize >= min);
        if !len_ok {
            let _ = fs::remove_file(&path);
            if let Ok(mut idx) = self.index.lock() {
                idx.remove_entry(digest);
            }
            self.stats.record_removal(digest);
            return None;
        }
        let cached = Arc::new(CachedFile {
            file,
            len: file_len,
        });
        if let Ok(mut idx) = self.index.lock() {
            let keep_prefetched = idx.entries.get(digest).is_some_and(|e| e.prefetched);
            idx.record_insert_with_origin(*digest, file_len, keep_prefetched);
            idx.insert_open_fd(*digest, Arc::clone(&cached));
        }
        Some(cached)
    }

    pub(crate) fn get_handle(
        &self,
        digest: &[u8; 32],
        expected_pack_len: usize,
    ) -> Result<Option<Arc<CachedFile>>, PersistenceError> {
        let found = self.get_cached_file(digest, None, Some(expected_pack_len));
        if found.is_some() {
            self.stats.record_handle_hit();
        } else {
            self.stats.record_handle_miss();
        }
        Ok(found)
    }

    pub(crate) fn get_whole(
        &self,
        digest: &[u8; 32],
        expected_len: usize,
    ) -> Result<Option<Vec<u8>>, PersistenceError> {
        let Some(cached) = self.get_cached_file(digest, None, Some(expected_len)) else {
            self.stats.record_whole_miss();
            return Ok(None);
        };
        let mut buf = vec![0u8; expected_len];
        if cached.read_exact_at(&mut buf, 0).is_err() {
            self.invalidate_open_fd(digest);
            self.stats.record_whole_miss();
            return Ok(None);
        }
        self.stats.record_whole_hit(digest, expected_len);
        Ok(Some(buf))
    }

    pub(crate) fn get_range(
        &self,
        digest: &[u8; 32],
        expected_pack_len: usize,
        offset: usize,
        len: usize,
    ) -> Result<Option<Vec<u8>>, PersistenceError> {
        let Some(end) = offset.checked_add(len).filter(|e| *e <= expected_pack_len) else {
            return Err(PersistenceError::Malformed);
        };
        let Some(cached) = self.get_cached_file(digest, Some(end), None) else {
            self.stats.record_range_miss();
            return Ok(None);
        };
        let mut buf = vec![0u8; len];
        if cached.read_exact_at(&mut buf, offset as u64).is_err() {
            self.invalidate_open_fd(digest);
            self.stats.record_range_miss();
            return Ok(None);
        }
        self.stats
            .record_range_hit(digest, expected_pack_len, offset, len);
        Ok(Some(buf))
    }

    pub(crate) fn get_ranges(
        &self,
        digest: &[u8; 32],
        expected_pack_len: usize,
        ranges: &[PackRange],
    ) -> Result<Option<Vec<Vec<u8>>>, PersistenceError> {
        let mut max_end = 0usize;
        for r in ranges {
            let end = r
                .offset
                .checked_add(r.length)
                .filter(|e| *e <= expected_pack_len)
                .ok_or(PersistenceError::Malformed)?;
            max_end = max_end.max(end);
        }
        let Some(cached) = self.get_cached_file(digest, Some(max_end), None) else {
            self.stats.record_range_miss();
            return Ok(None);
        };
        let mut out = Vec::with_capacity(ranges.len());
        let mut spans = Vec::with_capacity(ranges.len());
        for r in ranges {
            let mut buf = vec![0u8; r.length];
            if cached.read_exact_at(&mut buf, r.offset as u64).is_err() {
                self.invalidate_open_fd(digest);
                self.stats.record_range_miss();
                return Ok(None);
            }
            spans.push((r.offset, r.length));
            out.push(buf);
        }
        self.stats
            .record_ranges_hit(digest, expected_pack_len, &spans);
        Ok(Some(out))
    }

    fn prepare_write_slot(&self, digest: &[u8; 32], len: u64) -> PrepareSlot {
        if self.configured_max_bytes == 0 || len == 0 {
            return PrepareSlot::SkippedBudget;
        }
        let (budget, avail) = self.effective_budget_bytes();
        if avail < WAL_HEADROOM_BYTES || budget < len {
            return PrepareSlot::SkippedBudget;
        }
        let high_water = budget.saturating_mul(90) / 100;
        let low_water = budget.saturating_mul(80) / 100;

        let already_indexed = self
            .index
            .lock()
            .ok()
            .is_some_and(|idx| idx.entries.contains_key(digest));
        let dest = self.pack_path(digest);
        if already_indexed && dest.is_file() {
            if let Ok(mut idx) = self.index.lock() {
                idx.touch(digest);
            }
            return PrepareSlot::AlreadyCached;
        }

        let mut to_unlink: Vec<PathBuf> = Vec::new();
        let mut evicted_stats: Vec<([u8; 32], u64)> = Vec::new();
        let mut stale_removed = false;
        {
            let Ok(mut idx) = self.index.lock() else {
                return PrepareSlot::SkippedBudget;
            };
            if already_indexed {
                // External unlink detected outside lock; drop stale metadata/FD.
                idx.remove_entry(digest);
                stale_removed = true;
            }
            if idx.total_bytes.saturating_add(len) > high_water {
                let target = low_water.saturating_sub(len);
                while idx.total_bytes > target {
                    let Some((candidate, evicted_len)) = idx.pop_evictable() else {
                        break;
                    };
                    evicted_stats.push((candidate, evicted_len));
                    to_unlink.push(self.pack_path(&candidate));
                }
            }
            if idx.total_bytes.saturating_add(len) > budget {
                drop(idx);
                if stale_removed {
                    self.stats.record_removal(digest);
                }
                for (d, sz) in evicted_stats {
                    self.stats.record_eviction(&d, sz);
                }
                for path in to_unlink {
                    let _ = fs::remove_file(path);
                }
                return PrepareSlot::SkippedBudget;
            }
        }

        if stale_removed {
            self.stats.record_removal(digest);
        }
        for (d, sz) in evicted_stats {
            self.stats.record_eviction(&d, sz);
        }
        for path in to_unlink {
            let _ = fs::remove_file(path);
        }

        let Some(parent) = dest.parent() else {
            return PrepareSlot::SkippedBudget;
        };
        if fs::create_dir_all(parent).is_err() {
            return PrepareSlot::SkippedBudget;
        }
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let hex = super::codec::hex_encode(digest);
        let temp = parent.join(format!(
            "{hex}.part.{}.{}.{seq}",
            std::process::id(),
            thread_hash()
        ));
        PrepareSlot::Ready(temp, dest)
    }

    /// Best-effort write-through into local pack cache. Returns `true` if the
    /// pack is present in cache after the call, or `false` if skipped/failed.
    pub(crate) fn put_pack(&self, digest: &[u8; 32], bytes: &[u8]) -> bool {
        let (temp, dest) = match self.prepare_write_slot(digest, bytes.len() as u64) {
            PrepareSlot::Ready(t, d) => (t, d),
            PrepareSlot::AlreadyCached => return true,
            PrepareSlot::SkippedBudget => {
                self.stats.record_put_skipped();
                return false;
            }
        };
        let Ok(mut f) = OpenOptions::new().write(true).create_new(true).open(&temp) else {
            return false;
        };
        if f.write_all(bytes).is_err() || f.sync_data().is_err() {
            drop(f);
            let _ = fs::remove_file(&temp);
            return false;
        }
        drop(f);
        if fs::rename(&temp, &dest).is_err() {
            let _ = fs::remove_file(&temp);
            return false;
        }
        if let Ok(mut idx) = self.index.lock() {
            idx.remove_open_fd(digest);
            idx.record_insert(*digest, bytes.len() as u64);
        }
        self.stats
            .record_insert(*digest, PackOrigin::Foreground, bytes.len() as u64);
        true
    }

    /// Streams an immutable pack into a temp `.part` file while hashing SHA-256,
    /// then syncs and atomically promotes it into `PackCache`.
    pub(crate) fn put_pack_streaming_origin<F>(
        &self,
        digest: &[u8; 32],
        expected_len: usize,
        prefetched: bool,
        fetch: F,
    ) -> Result<StreamPutOutcome, PersistenceError>
    where
        F: FnOnce(&mut dyn Write) -> Result<u64, PersistenceError>,
    {
        let (temp, dest) = match self.prepare_write_slot(digest, expected_len as u64) {
            PrepareSlot::Ready(t, d) => (t, d),
            PrepareSlot::AlreadyCached => return Ok(StreamPutOutcome::AlreadyCached),
            PrepareSlot::SkippedBudget => {
                self.stats.record_put_skipped();
                return Ok(StreamPutOutcome::SkippedBudget);
            }
        };
        let Ok(file) = OpenOptions::new().write(true).create_new(true).open(&temp) else {
            return Ok(StreamPutOutcome::IoFailed);
        };
        let mut writer = HashingWriter {
            inner: BufWriter::with_capacity(STREAM_BUF_BYTES, file),
            hasher: Sha256::new(),
            written: 0,
        };
        let res = fetch(&mut writer);
        if let Err(e) = res {
            drop(writer);
            let _ = fs::remove_file(&temp);
            return Err(e);
        }
        if writer.inner.flush().is_err() {
            drop(writer);
            let _ = fs::remove_file(&temp);
            return Ok(StreamPutOutcome::IoFailed);
        }
        let actual_hash: [u8; 32] = writer.hasher.finalize().into();
        let written = writer.written;
        let Ok(file) = writer.inner.into_inner() else {
            let _ = fs::remove_file(&temp);
            return Ok(StreamPutOutcome::IoFailed);
        };
        if written != expected_len as u64 || actual_hash != *digest {
            drop(file);
            let _ = fs::remove_file(&temp);
            return Ok(StreamPutOutcome::IntegrityRejected);
        }
        if file.sync_data().is_err() {
            drop(file);
            let _ = fs::remove_file(&temp);
            return Ok(StreamPutOutcome::IoFailed);
        }
        drop(file);
        if fs::rename(&temp, &dest).is_err() {
            let _ = fs::remove_file(&temp);
            return Ok(StreamPutOutcome::IoFailed);
        }
        if let Ok(mut idx) = self.index.lock() {
            idx.remove_open_fd(digest);
            idx.record_insert_with_origin(*digest, expected_len as u64, prefetched);
        }
        let origin = if prefetched {
            PackOrigin::Prefetched
        } else {
            PackOrigin::Foreground
        };
        self.stats
            .record_insert(*digest, origin, expected_len as u64);
        Ok(StreamPutOutcome::Admitted)
    }

    pub(crate) fn drain_evictions(&self, out: &mut Vec<[u8; 32]>) {
        if let Ok(mut idx) = self.index.lock() {
            out.extend(idx.evicted.drain(..));
        }
    }

    pub(crate) fn mark_fg_use(&self, digest: &[u8; 32]) -> Option<u64> {
        self.index.lock().ok()?.mark_fg_use(digest)
    }

    pub(crate) fn cached_bytes(&self) -> u64 {
        self.index.lock().map_or(0, |i| i.total_bytes)
    }
}

struct HashingWriter {
    inner: BufWriter<File>,
    hasher: Sha256,
    written: u64,
}

impl Write for HashingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hasher.update(&buf[..n]);
        self.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn pack_rel_path(digest: &[u8; 32]) -> [u8; 72] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 72];
    out[0] = HEX[(digest[0] >> 4) as usize];
    out[1] = HEX[(digest[0] & 0x0f) as usize];
    out[2] = b'/';
    for (i, &b) in digest.iter().enumerate() {
        out[3 + i * 2] = HEX[(b >> 4) as usize];
        out[3 + i * 2 + 1] = HEX[(b & 0x0f) as usize];
    }
    out[67..72].copy_from_slice(b".pack");
    out
}

fn thread_hash() -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    std::thread::current().id().hash(&mut h);
    h.finish()
}
