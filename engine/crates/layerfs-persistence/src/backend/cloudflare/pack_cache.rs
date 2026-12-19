//! Local NVMe/disk pack cache at `<cache_dir>/cloudflare/<store_hash>/packs/<digest[0..2]>/<digest>.pack`.
use layerfs_storage::port::{PackRange, PersistenceError};
use nix::sys::statvfs::statvfs;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

const WAL_HEADROOM_BYTES: u64 = 128 * 1024 * 1024;
const MAX_OPEN_FDS: usize = 256;
const STREAM_BUF_BYTES: usize = 64 * 1024;
const STATVFS_TTL: Duration = Duration::from_secs(1);
const STATVFS_MAX_WRITES: u16 = 16;
const MAX_SPAN_CACHE_BYTES: usize = 8 * 1024 * 1024;
static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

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
struct CachedSpan {
    digest: [u8; 32],
    pack_len: usize,
    offset: usize,
    bytes: Arc<[u8]>,
    last_used: u64,
}

#[derive(Debug, Clone, Copy)]
struct StatvfsCache {
    sampled_at: Instant,
    writes_since_sample: u16,
    avail: u64,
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
    spans: Vec<CachedSpan>,
    span_bytes: usize,
    fd_tick: u64,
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
            spans: Vec::new(),
            span_bytes: 0,
            fd_tick: 0,
        }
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
        if let Some(existing) = self.entries.get_mut(&digest) {
            let prev_size = existing.size;
            let slot = existing.slot;
            existing.size = size;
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
        self.entries.insert(digest, CacheEntry { size, slot });
        self.total_bytes = self.total_bytes.saturating_add(size);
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
        }
    }

    fn remove_spans(&mut self, digest: &[u8; 32]) {
        let mut removed = 0usize;
        self.spans.retain(|s| {
            if &s.digest == digest {
                removed = removed.saturating_add(s.bytes.len());
                false
            } else {
                true
            }
        });
        self.span_bytes = self.span_bytes.saturating_sub(removed);
    }

    fn get_span_slice(
        &mut self,
        digest: &[u8; 32],
        expected_pack_len: usize,
        offset: usize,
        end: usize,
    ) -> Option<Vec<u8>> {
        let pos = self.spans.iter().position(|s| {
            &s.digest == digest
                && s.pack_len == expected_pack_len
                && offset >= s.offset
                && end <= s.offset + s.bytes.len()
        })?;
        self.fd_tick = self.fd_tick.wrapping_add(1);
        self.spans[pos].last_used = self.fd_tick;
        let rel = offset - self.spans[pos].offset;
        Some(self.spans[pos].bytes[rel..rel + (end - offset)].to_vec())
    }

    fn get_span_ranges(
        &mut self,
        digest: &[u8; 32],
        expected_pack_len: usize,
        ranges: &[PackRange],
    ) -> Option<Vec<Vec<u8>>> {
        let mut out = Vec::with_capacity(ranges.len());
        for r in ranges {
            let end = r.offset + r.length;
            let slice = self.get_span_slice(digest, expected_pack_len, r.offset, end)?;
            out.push(slice);
        }
        Some(out)
    }

    fn insert_span(
        &mut self,
        digest: [u8; 32],
        pack_len: usize,
        offset: usize,
        bytes: &[u8],
        max_bytes: usize,
    ) {
        if bytes.is_empty() || bytes.len() > max_bytes || self.entries.contains_key(&digest) {
            return;
        }
        let end = offset.saturating_add(bytes.len());
        self.fd_tick = self.fd_tick.wrapping_add(1);
        let tick = self.fd_tick;
        if let Some(existing) = self.spans.iter_mut().find(|s| {
            s.digest == digest
                && s.pack_len == pack_len
                && offset >= s.offset
                && end <= s.offset + s.bytes.len()
        }) {
            existing.last_used = tick;
            return;
        }
        while self.span_bytes.saturating_add(bytes.len()) > max_bytes && !self.spans.is_empty() {
            let Some((evict_pos, _)) = self
                .spans
                .iter()
                .enumerate()
                .min_by_key(|(_, s)| s.last_used)
            else {
                break;
            };
            let evicted = self.spans.swap_remove(evict_pos);
            self.span_bytes = self.span_bytes.saturating_sub(evicted.bytes.len());
        }
        if self.span_bytes.saturating_add(bytes.len()) <= max_bytes {
            self.span_bytes += bytes.len();
            self.spans.push(CachedSpan {
                digest,
                pack_len,
                offset,
                bytes: Arc::from(bytes),
                last_used: tick,
            });
        }
    }

    fn pop_evictable(&mut self) -> Option<[u8; 32]> {
        let mut cursor = self.head;
        while let Some(slot) = cursor {
            let Some(node) = self.slots[slot].as_ref() else {
                break;
            };
            let digest = node.digest;
            let next = node.next;
            if !self.pinned.contains_key(&digest) {
                self.remove_entry(&digest);
                return Some(digest);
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
    statvfs_cache: Mutex<Option<StatvfsCache>>,
    shard_ready: [AtomicU64; 4],
}

impl PackCache {
    pub(crate) fn open(
        store_dir: &Path,
        configured_max_bytes: u64,
    ) -> Result<Self, PersistenceError> {
        let packs_dir = store_dir.join("packs");
        fs::create_dir_all(&packs_dir).map_err(|_| PersistenceError::BackendUnavailable)?;
        let cache = Self {
            packs_dir,
            configured_max_bytes,
            index: Mutex::new(CacheIndex::new()),
            statvfs_cache: Mutex::new(None),
            shard_ready: std::array::from_fn(|_| AtomicU64::new(0)),
        };
        cache.scan_existing();
        Ok(cache)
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
            for (_, digest, size) in found {
                idx.record_insert(digest, size);
            }
        }
    }

    pub(crate) fn effective_budget_bytes(&self) -> (u64, u64) {
        self.sample_budget_bytes(0, false)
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
            return None;
        }
        let cached = Arc::new(CachedFile {
            file,
            len: file_len,
        });
        if let Ok(mut idx) = self.index.lock() {
            idx.record_insert(*digest, file_len);
            idx.insert_open_fd(*digest, Arc::clone(&cached));
        }
        Some(cached)
    }

    pub(crate) fn get_handle(
        &self,
        digest: &[u8; 32],
        expected_pack_len: usize,
    ) -> Result<Option<Arc<CachedFile>>, PersistenceError> {
        Ok(self.get_cached_file(digest, None, Some(expected_pack_len)))
    }

    pub(crate) fn get_whole(
        &self,
        digest: &[u8; 32],
        expected_len: usize,
    ) -> Result<Option<Vec<u8>>, PersistenceError> {
        let Some(cached) = self.get_cached_file(digest, None, Some(expected_len)) else {
            return Ok(None);
        };
        let mut buf = vec![0u8; expected_len];
        if cached.read_exact_at(&mut buf, 0).is_err() {
            self.invalidate_open_fd(digest);
            return Ok(None);
        }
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
                    return Ok(Some(slice));
                }
            }
        }
        if let Some(cached) = self.get_cached_file(digest, Some(end), None) {
            let mut buf = vec![0u8; len];
            if cached.read_exact_at(&mut buf, offset as u64).is_err() {
                self.invalidate_open_fd(digest);
                return Ok(None);
            }
            return Ok(Some(buf));
        }
        if let Ok(mut idx) = self.index.lock() {
            if let Some(slice) = idx.get_span_slice(digest, expected_pack_len, offset, end) {
                return Ok(Some(slice));
            }
        }
        Ok(None)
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
        if let Ok(mut idx) = self.index.lock() {
            if !idx.entries.contains_key(digest) {
                if let Some(out) = idx.get_span_ranges(digest, expected_pack_len, ranges) {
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
                    return Ok(None);
                }
                out.push(buf);
            }
            return Ok(Some(out));
        }
        if let Ok(mut idx) = self.index.lock() {
            if let Some(out) = idx.get_span_ranges(digest, expected_pack_len, ranges) {
                return Ok(Some(out));
            }
        }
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

    fn prepare_write_slot(&self, digest: &[u8; 32], len: u64) -> Option<(File, PathBuf, PathBuf)> {
        if self.configured_max_bytes == 0 || len == 0 {
            return None;
        }
        let (budget, avail) = self.sample_budget_bytes(len, true);
        if avail < WAL_HEADROOM_BYTES || budget < len {
            return None;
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
            return None;
        }

        let mut to_unlink: Vec<PathBuf> = Vec::new();
        {
            let Ok(mut idx) = self.index.lock() else {
                return None;
            };
            if already_indexed {
                // External unlink detected outside lock; drop stale metadata/FD.
                idx.remove_entry(digest);
            }
            if idx.total_bytes.saturating_add(len) > high_water {
                let target = low_water.saturating_sub(len);
                while idx.total_bytes > target {
                    let Some(candidate) = idx.pop_evictable() else {
                        break;
                    };
                    to_unlink.push(self.pack_path(&candidate));
                }
            }
            if idx.total_bytes.saturating_add(len) > budget {
                drop(idx);
                for path in to_unlink {
                    let _ = fs::remove_file(path);
                }
                return None;
            }
        }

        for path in to_unlink {
            let _ = fs::remove_file(path);
        }

        let parent = dest.parent()?;
        let shard = digest[0];
        if !self.is_shard_ready(shard) {
            if fs::create_dir_all(parent).is_err() {
                self.invalidate_statvfs_cache();
                return None;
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
                    return None;
                }
                self.mark_shard_ready(shard);
                match OpenOptions::new().write(true).create_new(true).open(&temp) {
                    Ok(f) => f,
                    Err(_) => {
                        self.invalidate_statvfs_cache();
                        return None;
                    }
                }
            }
            Err(_) => {
                self.invalidate_statvfs_cache();
                return None;
            }
        };
        Some((file, temp, dest))
    }

    /// Best-effort write-through into local pack cache. Silently skips caching
    /// if the disk falls below WAL headroom or budget even after LRU eviction.
    pub(crate) fn put_pack(&self, digest: &[u8; 32], bytes: &[u8]) {
        let Some((mut f, temp, dest)) = self.prepare_write_slot(digest, bytes.len() as u64) else {
            return;
        };
        if f.write_all(bytes).is_err() {
            drop(f);
            self.invalidate_statvfs_cache();
            let _ = fs::remove_file(&temp);
            return;
        }
        drop(f);
        if fs::rename(&temp, &dest).is_err() {
            self.invalidate_statvfs_cache();
            let _ = fs::remove_file(&temp);
            return;
        }
        if let Ok(mut idx) = self.index.lock() {
            idx.remove_open_fd(digest);
            idx.remove_spans(digest);
            idx.record_insert(*digest, bytes.len() as u64);
        }
    }

    /// Streams an immutable pack into a temp `.part` file while hashing SHA-256,
    /// flushes, verifies length/SHA-256, and atomically promotes it into `PackCache`.
    pub(crate) fn put_pack_streaming<F>(
        &self,
        digest: &[u8; 32],
        expected_len: usize,
        fetch: F,
    ) -> Result<bool, PersistenceError>
    where
        F: FnOnce(&mut dyn Write) -> Result<u64, PersistenceError>,
    {
        let Some((file, temp, dest)) = self.prepare_write_slot(digest, expected_len as u64) else {
            return Ok(false);
        };
        let mut writer = HashingWriter {
            inner: BufWriter::with_capacity(STREAM_BUF_BYTES, file),
            hasher: Sha256::new(),
            written: 0,
        };
        let res = fetch(&mut writer);
        if res.is_err() || writer.inner.flush().is_err() {
            if res.is_ok() {
                self.invalidate_statvfs_cache();
            }
            drop(writer);
            let _ = fs::remove_file(&temp);
            return match res {
                Err(e) => Err(e),
                Ok(_) => Ok(false),
            };
        }
        let actual_hash: [u8; 32] = writer.hasher.finalize().into();
        let written = writer.written;
        let Ok(file) = writer.inner.into_inner() else {
            self.invalidate_statvfs_cache();
            let _ = fs::remove_file(&temp);
            return Ok(false);
        };
        if written != expected_len as u64 || actual_hash != *digest {
            drop(file);
            let _ = fs::remove_file(&temp);
            return Ok(false);
        }
        drop(file);
        if fs::rename(&temp, &dest).is_err() {
            self.invalidate_statvfs_cache();
            let _ = fs::remove_file(&temp);
            return Ok(false);
        }
        if let Ok(mut idx) = self.index.lock() {
            idx.remove_open_fd(digest);
            idx.remove_spans(digest);
            idx.record_insert(*digest, expected_len as u64);
        }
        Ok(true)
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
