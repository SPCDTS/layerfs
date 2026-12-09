//! Local NVMe/disk pack cache at `<cache_dir>/cloudflare/<store_hash>/packs/<digest[0..2]>/<digest>.pack`.
use super::codec::hex_encode;
use layerfs_storage::port::PersistenceError;
use nix::sys::statvfs::statvfs;
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::UNIX_EPOCH;

const WAL_HEADROOM_BYTES: u64 = 128 * 1024 * 1024;
static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
struct CacheIndex {
    entries: HashMap<[u8; 32], u64>,
    lru: VecDeque<[u8; 32]>,
    pinned: HashMap<[u8; 32], usize>,
    total_bytes: u64,
}

impl CacheIndex {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            lru: VecDeque::new(),
            pinned: HashMap::new(),
            total_bytes: 0,
        }
    }

    fn touch(&mut self, digest: &[u8; 32]) {
        if self.entries.contains_key(digest) {
            if let Some(pos) = self.lru.iter().position(|d| d == digest) {
                self.lru.remove(pos);
            }
            self.lru.push_back(*digest);
        }
    }

    fn record_insert(&mut self, digest: [u8; 32], size: u64) {
        if let Some(prev) = self.entries.insert(digest, size) {
            self.total_bytes = self.total_bytes.saturating_sub(prev);
        }
        self.total_bytes = self.total_bytes.saturating_add(size);
        if let Some(pos) = self.lru.iter().position(|d| *d == digest) {
            self.lru.remove(pos);
        }
        self.lru.push_back(digest);
    }

    fn remove_entry(&mut self, digest: &[u8; 32]) {
        if let Some(size) = self.entries.remove(digest) {
            self.total_bytes = self.total_bytes.saturating_sub(size);
        }
        if let Some(pos) = self.lru.iter().position(|d| d == digest) {
            self.lru.remove(pos);
        }
    }
}

#[derive(Debug)]
pub(crate) struct PackCache {
    packs_dir: PathBuf,
    configured_max_bytes: u64,
    index: Mutex<CacheIndex>,
}

impl PackCache {
    pub(crate) fn open(store_dir: &Path, configured_max_bytes: u64) -> Result<Self, PersistenceError> {
        let packs_dir = store_dir.join("packs");
        fs::create_dir_all(&packs_dir).map_err(|_| PersistenceError::BackendUnavailable)?;
        let cache = Self {
            packs_dir,
            configured_max_bytes,
            index: Mutex::new(CacheIndex::new()),
        };
        cache.scan_existing();
        Ok(cache)
    }

    fn pack_path(&self, digest: &[u8; 32]) -> PathBuf {
        let hex = hex_encode(digest);
        self.packs_dir.join(&hex[0..2]).join(format!("{hex}.pack"))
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
            for (_, digest, size) in found {
                idx.record_insert(digest, size);
            }
        }
    }

    pub(crate) fn effective_budget_bytes(&self) -> (u64, u64) {
        let Ok(st) = statvfs(&self.packs_dir) else {
            return (self.configured_max_bytes, u64::MAX);
        };
        let avail = (st.fragment_size() as u64).saturating_mul(st.blocks_available() as u64);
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

    pub(crate) fn get_whole(
        &self,
        digest: &[u8; 32],
        expected_len: usize,
    ) -> Result<Option<Vec<u8>>, PersistenceError> {
        let path = self.pack_path(digest);
        let file = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Ok(mut idx) = self.index.lock() {
                    idx.remove_entry(digest);
                }
                return Ok(None);
            }
            Err(_) => return Ok(None),
        };
        let Ok(meta) = file.metadata() else {
            return Ok(None);
        };
        if meta.len() as usize != expected_len {
            let _ = fs::remove_file(&path);
            if let Ok(mut idx) = self.index.lock() {
                idx.remove_entry(digest);
            }
            return Ok(None);
        }
        let mut buf = vec![0u8; expected_len];
        if file.read_exact_at(&mut buf, 0).is_err() {
            return Ok(None);
        }
        if let Ok(mut idx) = self.index.lock() {
            idx.touch(digest);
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
        if offset.checked_add(len).is_none_or(|end| end > expected_pack_len) {
            return Err(PersistenceError::Malformed);
        }
        let path = self.pack_path(digest);
        let file = match File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Ok(mut idx) = self.index.lock() {
                    idx.remove_entry(digest);
                }
                return Ok(None);
            }
            Err(_) => return Ok(None),
        };
        let Ok(meta) = file.metadata() else {
            return Ok(None);
        };
        if (meta.len() as usize) < offset + len {
            let _ = fs::remove_file(&path);
            if let Ok(mut idx) = self.index.lock() {
                idx.remove_entry(digest);
            }
            return Ok(None);
        }
        let mut buf = vec![0u8; len];
        if file.read_exact_at(&mut buf, offset as u64).is_err() {
            return Ok(None);
        }
        if let Ok(mut idx) = self.index.lock() {
            idx.touch(digest);
        }
        Ok(Some(buf))
    }

    /// Best-effort write-through into local pack cache. Silently skips caching
    /// if the disk falls below WAL headroom or budget even after LRU eviction.
    pub(crate) fn put_pack(&self, digest: &[u8; 32], bytes: &[u8]) {
        if self.configured_max_bytes == 0 || bytes.is_empty() {
            return;
        }
        let (budget, avail) = self.effective_budget_bytes();
        if avail < WAL_HEADROOM_BYTES || budget < bytes.len() as u64 {
            return;
        }
        let high_water = budget.saturating_mul(90) / 100;
        let low_water = budget.saturating_mul(80) / 100;

        let mut to_unlink: Vec<PathBuf> = Vec::new();
        {
            let Ok(mut idx) = self.index.lock() else {
                return;
            };
            if idx.entries.contains_key(digest) && self.pack_path(digest).is_file() {
                idx.touch(digest);
                return;
            }
            if idx.total_bytes.saturating_add(bytes.len() as u64) > high_water {
                let target = low_water.saturating_sub(bytes.len() as u64);
                let mut skipped: HashSet<[u8; 32]> = HashSet::new();
                while idx.total_bytes > target {
                    let Some(candidate) = idx.lru.pop_front() else {
                        break;
                    };
                    if idx.pinned.contains_key(&candidate) {
                        if skipped.insert(candidate) {
                            idx.lru.push_back(candidate);
                        } else {
                            idx.lru.push_back(candidate);
                            break;
                        }
                        continue;
                    }
                    if let Some(size) = idx.entries.remove(&candidate) {
                        idx.total_bytes = idx.total_bytes.saturating_sub(size);
                        to_unlink.push(self.pack_path(&candidate));
                    }
                }
            }
            if idx.total_bytes.saturating_add(bytes.len() as u64) > budget {
                for path in to_unlink {
                    let _ = fs::remove_file(path);
                }
                return;
            }
        }

        for path in to_unlink {
            let _ = fs::remove_file(path);
        }

        let dest = self.pack_path(digest);
        let Some(parent) = dest.parent() else {
            return;
        };
        if fs::create_dir_all(parent).is_err() {
            return;
        }
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let hex = hex_encode(digest);
        let temp = parent.join(format!(
            "{hex}.part.{}.{}.{seq}",
            std::process::id(),
            thread_hash()
        ));
        let Ok(mut f) = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
        else {
            return;
        };
        if f.write_all(bytes).is_err() || f.sync_data().is_err() {
            drop(f);
            let _ = fs::remove_file(&temp);
            return;
        }
        let ok_len = f
            .metadata()
            .map(|m| m.len() == bytes.len() as u64)
            .unwrap_or(false);
        drop(f);
        if !ok_len || fs::rename(&temp, &dest).is_err() {
            let _ = fs::remove_file(&temp);
            return;
        }
        if let Ok(mut idx) = self.index.lock() {
            idx.record_insert(*digest, bytes.len() as u64);
        }
    }

    pub(crate) fn cached_bytes(&self) -> u64 {
        self.index.lock().map_or(0, |i| i.total_bytes)
    }
}

fn thread_hash() -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    std::thread::current().id().hash(&mut h);
    h.finish()
}
