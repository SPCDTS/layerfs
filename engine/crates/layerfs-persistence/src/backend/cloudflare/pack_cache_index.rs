//! In-memory LRU, open-FD table, and bounded range-span index for [`super::PackCache`].
use layerfs_storage::port::PackRange;
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::sync::Arc;

const MAX_OPEN_FDS: usize = 256;
const MAX_EVICTION_LOG: usize = 2048;

#[derive(Debug)]
pub(crate) struct CachedFile {
    pub(super) file: File,
    pub(super) len: u64,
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

#[derive(Debug)]
struct LruNode {
    digest: [u8; 32],
    prev: Option<usize>,
    next: Option<usize>,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct CacheEntry {
    pub(super) size: u64,
    slot: usize,
    pub(super) prefetched: bool,
    used_by_fg: bool,
}

#[derive(Debug)]
pub(super) struct CacheIndex {
    pub(super) entries: HashMap<[u8; 32], CacheEntry>,
    slots: Vec<Option<LruNode>>,
    free_slots: Vec<usize>,
    head: Option<usize>,
    tail: Option<usize>,
    pub(super) pinned: HashMap<[u8; 32], usize>,
    pub(super) total_bytes: u64,
    open_fds: Vec<OpenFdEntry>,
    spans: Vec<CachedSpan>,
    span_bytes: usize,
    fd_tick: u64,
    pub(super) evicted: VecDeque<[u8; 32]>,
}

impl CacheIndex {
    pub(super) fn new() -> Self {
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
        let (prev, next) = (node.prev, node.next);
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

    pub(super) fn touch(&mut self, digest: &[u8; 32]) {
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

    pub(super) fn record_insert(&mut self, digest: [u8; 32], size: u64) {
        self.record_insert_with_origin(digest, size, false);
    }

    pub(super) fn record_insert_with_origin(
        &mut self,
        digest: [u8; 32],
        size: u64,
        prefetched: bool,
    ) {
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

    pub(super) fn mark_fg_use(&mut self, digest: &[u8; 32]) -> Option<u64> {
        let entry = self.entries.get_mut(digest)?;
        if entry.prefetched && !entry.used_by_fg {
            entry.used_by_fg = true;
            return Some(entry.size);
        }
        None
    }

    pub(super) fn remove_open_fd(&mut self, digest: &[u8; 32]) {
        if let Some(pos) = self.open_fds.iter().position(|e| &e.digest == digest) {
            self.open_fds.swap_remove(pos);
        }
    }

    pub(super) fn get_open_fd(&mut self, digest: &[u8; 32]) -> Option<Arc<CachedFile>> {
        let pos = self.open_fds.iter().position(|e| &e.digest == digest)?;
        self.fd_tick = self.fd_tick.wrapping_add(1);
        self.open_fds[pos].last_used = self.fd_tick;
        let file = Arc::clone(&self.open_fds[pos].file);
        self.touch(digest);
        Some(file)
    }

    pub(super) fn insert_open_fd(&mut self, digest: [u8; 32], file: Arc<CachedFile>) {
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

    pub(super) fn remove_entry(&mut self, digest: &[u8; 32]) {
        self.remove_open_fd(digest);
        if let Some(entry) = self.entries.remove(digest) {
            self.total_bytes = self.total_bytes.saturating_sub(entry.size);
            self.free_slot(entry.slot);
            self.note_evicted(*digest);
        }
    }

    pub(super) fn remove_spans(&mut self, digest: &[u8; 32]) {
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

    pub(super) fn get_span_slice(
        &mut self,
        digest: &[u8; 32],
        expected_pack_len: usize,
        offset: usize,
        end: usize,
    ) -> Option<Vec<u8>> {
        let len = end.checked_sub(offset)?;
        let pos = self.spans.iter().position(|s| {
            &s.digest == digest
                && s.pack_len == expected_pack_len
                && offset >= s.offset
                && end <= s.offset.saturating_add(s.bytes.len())
        })?;
        self.fd_tick = self.fd_tick.wrapping_add(1);
        self.spans[pos].last_used = self.fd_tick;
        let rel = offset - self.spans[pos].offset;
        Some(self.spans[pos].bytes[rel..rel + len].to_vec())
    }

    pub(super) fn get_span_ranges(
        &mut self,
        digest: &[u8; 32],
        expected_pack_len: usize,
        ranges: &[PackRange],
    ) -> Option<Vec<Vec<u8>>> {
        let mut out = Vec::with_capacity(ranges.len());
        for r in ranges {
            let end = r.offset.checked_add(r.length)?;
            let slice = self.get_span_slice(digest, expected_pack_len, r.offset, end)?;
            out.push(slice);
        }
        Some(out)
    }

    pub(super) fn insert_span(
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
                && end <= s.offset.saturating_add(s.bytes.len())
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

    pub(super) fn pop_evictable(&mut self) -> Option<([u8; 32], u64)> {
        let mut cursor = self.head;
        while let Some(slot) = cursor {
            let Some(node) = self.slots[slot].as_ref() else {
                break;
            };
            let (digest, next) = (node.digest, node.next);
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
