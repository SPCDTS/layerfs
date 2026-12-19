//! Local NVMe/disk pack cache at `<cache_dir>/cloudflare/<store_hash>/packs/<digest[0..2]>/<digest>.pack`.
#[path = "pack_cache_index.rs"]
mod index;

use super::pack_attribution::{PackCacheMetricsSnapshot, PackCacheStats, PackOrigin};
use index::CacheIndex;
pub(crate) use index::CachedFile;
use layerfs_storage::port::{PackRange, PersistenceError};
use nix::sys::statvfs::statvfs;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

const WAL_HEADROOM_BYTES: u64 = 128 * 1024 * 1024;
const STREAM_BUF_BYTES: usize = 64 * 1024;
const STATVFS_TTL: Duration = Duration::from_secs(1);
const STATVFS_MAX_WRITES: u16 = 16;
const MAX_SPAN_CACHE_BYTES: usize = 8 * 1024 * 1024;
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
    Ready(File, PathBuf, PathBuf),
    AlreadyCached,
    SkippedBudget,
    IoFailed,
}

#[derive(Debug, Clone, Copy)]
struct StatvfsCache {
    sampled_at: Instant,
    writes_since_sample: u16,
    avail: u64,
}

#[derive(Debug)]
pub(crate) struct PackCache {
    packs_dir: PathBuf,
    configured_max_bytes: u64,
    index: Mutex<CacheIndex>,
    statvfs_cache: Mutex<Option<StatvfsCache>>,
    shard_ready: [AtomicU64; 4],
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
            statvfs_cache: Mutex::new(None),
            shard_ready: std::array::from_fn(|_| AtomicU64::new(0)),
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

    fn mark_shard_ready(&self, shard: u8) {
        self.shard_ready[(shard >> 6) as usize].fetch_or(1u64 << (shard & 63), Ordering::Release);
    }

    fn clear_shard_ready(&self, shard: u8) {
        self.shard_ready[(shard >> 6) as usize]
            .fetch_and(!(1u64 << (shard & 63)), Ordering::Release);
    }

    fn is_shard_ready(&self, shard: u8) -> bool {
        (self.shard_ready[(shard >> 6) as usize].load(Ordering::Acquire) & (1u64 << (shard & 63)))
            != 0
    }

    fn invalidate_statvfs_cache(&self) {
        if let Ok(mut guard) = self.statvfs_cache.lock() {
            *guard = None;
        }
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
            if let Some(shard_name) = shard_path.file_name().and_then(|n| n.to_str()) {
                if shard_name.len() == 2 {
                    if let Some(raw) = super::codec::hex_decode(shard_name) {
                        if raw.len() == 1 {
                            self.mark_shard_ready(raw[0]);
                        }
                    }
                }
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
        self.sample_budget_bytes(0, false)
    }

    pub(crate) fn can_cache_len(&self, len: usize) -> bool {
        if self.configured_max_bytes == 0 || len == 0 {
            return false;
        }
        let (budget, avail) = self.effective_budget_bytes();
        avail >= WAL_HEADROOM_BYTES && budget >= len as u64
    }

    fn sample_budget_bytes(&self, reserve_write_bytes: u64, count_write: bool) -> (u64, u64) {
        if let Ok(mut guard) = self.statvfs_cache.lock() {
            if let Some(st) = guard.as_mut() {
                if st.sampled_at.elapsed() < STATVFS_TTL
                    && st.writes_since_sample < STATVFS_MAX_WRITES
                {
                    let avail = st.avail;
                    if count_write {
                        st.writes_since_sample += 1;
                        st.avail = st.avail.saturating_sub(reserve_write_bytes);
                    }
                    let cap = self.configured_max_bytes.min(avail / 4);
                    return (cap, avail);
                }
            }
        }
        let Ok(st) = statvfs(&self.packs_dir) else {
            return (self.configured_max_bytes, u64::MAX);
        };
        #[allow(clippy::unnecessary_cast)]
        let avail = (st.fragment_size() as u64).saturating_mul(st.blocks_available() as u64);
        if let Ok(mut guard) = self.statvfs_cache.lock() {
            *guard = Some(StatvfsCache {
                sampled_at: Instant::now(),
                writes_since_sample: u16::from(count_write),
                avail: avail.saturating_sub(reserve_write_bytes),
            });
        }
        let cap = self.configured_max_bytes.min(avail / 4);
        (cap, avail)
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
        if let Ok(mut idx) = self.index.lock() {
            if !idx.entries.contains_key(digest) {
                if let Some(slice) = idx.get_span_slice(digest, expected_pack_len, offset, end) {
                    self.stats
                        .record_range_hit(digest, expected_pack_len, offset, len);
                    return Ok(Some(slice));
                }
            }
        }
        if let Some(cached) = self.get_cached_file(digest, Some(end), None) {
            let mut buf = vec![0u8; len];
            if cached.read_exact_at(&mut buf, offset as u64).is_err() {
                self.invalidate_open_fd(digest);
                self.stats.record_range_miss();
                return Ok(None);
            }
            self.stats
                .record_range_hit(digest, expected_pack_len, offset, len);
            return Ok(Some(buf));
        }
        if let Ok(mut idx) = self.index.lock() {
            if let Some(slice) = idx.get_span_slice(digest, expected_pack_len, offset, end) {
                self.stats
                    .record_range_hit(digest, expected_pack_len, offset, len);
                return Ok(Some(slice));
            }
        }
        self.stats.record_range_miss();
        Ok(None)
    }

    pub(crate) fn get_ranges(
        &self,
        digest: &[u8; 32],
        expected_pack_len: usize,
        ranges: &[PackRange],
    ) -> Result<Option<Vec<Vec<u8>>>, PersistenceError> {
        let mut max_end = 0usize;
        let mut span_pairs = Vec::with_capacity(ranges.len());
        for r in ranges {
            let end = r
                .offset
                .checked_add(r.length)
                .filter(|e| *e <= expected_pack_len)
                .ok_or(PersistenceError::Malformed)?;
            max_end = max_end.max(end);
            span_pairs.push((r.offset, r.length));
        }
        if let Ok(mut idx) = self.index.lock() {
            if !idx.entries.contains_key(digest) {
                if let Some(out) = idx.get_span_ranges(digest, expected_pack_len, ranges) {
                    self.stats
                        .record_ranges_hit(digest, expected_pack_len, &span_pairs);
                    return Ok(Some(out));
                }
            }
        }
        if let Some(cached) = self.get_cached_file(digest, Some(max_end), None) {
            let mut out = Vec::with_capacity(ranges.len());
            for r in ranges {
                let mut buf = vec![0u8; r.length];
                if cached.read_exact_at(&mut buf, r.offset as u64).is_err() {
                    self.invalidate_open_fd(digest);
                    self.stats.record_range_miss();
                    return Ok(None);
                }
                out.push(buf);
            }
            self.stats
                .record_ranges_hit(digest, expected_pack_len, &span_pairs);
            return Ok(Some(out));
        }
        if let Ok(mut idx) = self.index.lock() {
            if let Some(out) = idx.get_span_ranges(digest, expected_pack_len, ranges) {
                self.stats
                    .record_ranges_hit(digest, expected_pack_len, &span_pairs);
                return Ok(Some(out));
            }
        }
        self.stats.record_range_miss();
        Ok(None)
    }

    pub(crate) fn put_span(
        &self,
        digest: &[u8; 32],
        expected_pack_len: usize,
        offset: usize,
        bytes: &[u8],
    ) {
        let max_bytes = (MAX_SPAN_CACHE_BYTES as u64).min(self.configured_max_bytes) as usize;
        if max_bytes == 0 || bytes.is_empty() {
            return;
        }
        if let Ok(mut idx) = self.index.lock() {
            idx.insert_span(*digest, expected_pack_len, offset, bytes, max_bytes);
        }
    }

    fn prepare_write_slot(&self, digest: &[u8; 32], len: u64) -> PrepareSlot {
        if self.configured_max_bytes == 0 || len == 0 {
            return PrepareSlot::SkippedBudget;
        }
        let (budget, avail) = self.sample_budget_bytes(len, true);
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
            return PrepareSlot::IoFailed;
        };
        let shard = digest[0];
        if !self.is_shard_ready(shard) {
            if fs::create_dir_all(parent).is_err() {
                self.invalidate_statvfs_cache();
                return PrepareSlot::IoFailed;
            }
            self.mark_shard_ready(shard);
        }
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let hex = super::codec::hex_encode(digest);
        let temp = parent.join(format!(
            "{hex}.part.{}.{}.{seq}",
            std::process::id(),
            thread_hash()
        ));
        let file = match OpenOptions::new().write(true).create_new(true).open(&temp) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.clear_shard_ready(shard);
                if fs::create_dir_all(parent).is_err() {
                    self.invalidate_statvfs_cache();
                    return PrepareSlot::IoFailed;
                }
                self.mark_shard_ready(shard);
                match OpenOptions::new().write(true).create_new(true).open(&temp) {
                    Ok(f) => f,
                    Err(_) => {
                        self.invalidate_statvfs_cache();
                        return PrepareSlot::IoFailed;
                    }
                }
            }
            Err(_) => {
                self.invalidate_statvfs_cache();
                return PrepareSlot::IoFailed;
            }
        };
        PrepareSlot::Ready(file, temp, dest)
    }

    /// Best-effort write-through into local pack cache. Returns `true` if the
    /// pack is present in cache after the call, or `false` if skipped/failed.
    pub(crate) fn put_pack(&self, digest: &[u8; 32], bytes: &[u8]) -> bool {
        let (mut f, temp, dest) = match self.prepare_write_slot(digest, bytes.len() as u64) {
            PrepareSlot::Ready(f, t, d) => (f, t, d),
            PrepareSlot::AlreadyCached => return true,
            PrepareSlot::SkippedBudget => {
                self.stats.record_put_skipped();
                return false;
            }
            PrepareSlot::IoFailed => return false,
        };
        if f.write_all(bytes).is_err() {
            drop(f);
            self.invalidate_statvfs_cache();
            let _ = fs::remove_file(&temp);
            return false;
        }
        drop(f);
        if fs::rename(&temp, &dest).is_err() {
            self.invalidate_statvfs_cache();
            let _ = fs::remove_file(&temp);
            return false;
        }
        if let Ok(mut idx) = self.index.lock() {
            idx.remove_open_fd(digest);
            idx.remove_spans(digest);
            idx.record_insert(*digest, bytes.len() as u64);
        }
        self.stats
            .record_insert(*digest, PackOrigin::Foreground, bytes.len() as u64);
        true
    }

    /// Streams an immutable pack into a temp `.part` file while hashing SHA-256,
    /// flushes, verifies length/SHA-256, and atomically promotes it into `PackCache`.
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
        let (file, temp, dest) = match self.prepare_write_slot(digest, expected_len as u64) {
            PrepareSlot::Ready(f, t, d) => (f, t, d),
            PrepareSlot::AlreadyCached => return Ok(StreamPutOutcome::AlreadyCached),
            PrepareSlot::SkippedBudget => {
                self.stats.record_put_skipped();
                return Ok(StreamPutOutcome::SkippedBudget);
            }
            PrepareSlot::IoFailed => return Ok(StreamPutOutcome::IoFailed),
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
            self.invalidate_statvfs_cache();
            drop(writer);
            let _ = fs::remove_file(&temp);
            return Ok(StreamPutOutcome::IoFailed);
        }
        let actual_hash: [u8; 32] = writer.hasher.finalize().into();
        let written = writer.written;
        let Ok(file) = writer.inner.into_inner() else {
            self.invalidate_statvfs_cache();
            let _ = fs::remove_file(&temp);
            return Ok(StreamPutOutcome::IoFailed);
        };
        if written != expected_len as u64 || actual_hash != *digest {
            drop(file);
            let _ = fs::remove_file(&temp);
            return Ok(StreamPutOutcome::IntegrityRejected);
        }
        drop(file);
        if fs::rename(&temp, &dest).is_err() {
            self.invalidate_statvfs_cache();
            let _ = fs::remove_file(&temp);
            return Ok(StreamPutOutcome::IoFailed);
        }
        if let Ok(mut idx) = self.index.lock() {
            idx.remove_open_fd(digest);
            idx.remove_spans(digest);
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
