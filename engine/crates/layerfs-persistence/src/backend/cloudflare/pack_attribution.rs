//! Bounded `PackCache` hit/miss and prefetched byte-utilization attribution.
//!
//! Tracks up to `MAX_TRACKED_PACKS` resident packs with a 128-slice (`u128`)
//! coverage bitmask so foreground reads can attribute unique prefetched bytes
//! actually read vs unused without unbounded per-pack state. Evicted packs fold
//! into `retired_*` accumulators, and generation-tagged `order` entries ensure
//! removals and re-insertions never leak queue entries or prematurely evict.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

pub(crate) const MAX_TRACKED_PACKS: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PackOrigin {
    Foreground,
    Prefetched,
    PreExisting,
}

/// Bounded snapshot of `PackCache` hit/miss, eviction, and prefetch utilization metrics.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PackCacheMetricsSnapshot {
    /// Whole-pack cache hits.
    pub whole_hits: u64,
    /// Whole-pack cache misses.
    pub whole_misses: u64,
    /// Byte-range cache hits.
    pub range_hits: u64,
    /// Byte-range cache misses.
    pub range_misses: u64,
    /// Cached file-handle pool hits.
    pub handle_hits: u64,
    /// Cached file-handle pool misses.
    pub handle_misses: u64,
    /// Logical bytes served from cache hits.
    pub hit_bytes: u64,
    /// Number of packs evicted from cache.
    pub evictions: u64,
    /// Total bytes evicted from cache.
    pub evicted_bytes: u64,
    /// Current resident bytes in cache.
    pub resident_bytes: u64,
    /// Current resident pack count in cache.
    pub resident_packs: u64,
    /// Foreground cache insertions completed.
    pub puts_fg: u64,
    /// Foreground bytes inserted into cache.
    pub puts_fg_bytes: u64,
    /// Cache insertions skipped due to policy, budget, or races.
    pub puts_skipped: u64,
    /// Background-prefetched packs stored in cache.
    pub prefetched_stored_packs: u64,
    /// Background-prefetched bytes stored in cache.
    pub prefetched_stored_bytes: u64,
    /// Prefetched packs read by at least one foreground hit.
    pub prefetched_used_packs: u64,
    /// Prefetched packs evicted or still unread.
    pub prefetched_unused_packs: u64,
    /// Bytes from prefetched packs whose content was actually served or used.
    pub prefetched_used_bytes: u64,
    /// Prefetched bytes remaining unused (`stored - used`).
    pub prefetched_unused_bytes: u64,
    /// Total bytes served on foreground hits against prefetched packs.
    pub prefetched_hit_bytes_served: u64,
    /// Attribution entries folded into aggregates when table capacity is exceeded.
    pub attribution_folded_evictions: u64,
}

impl PackCacheMetricsSnapshot {
    /// Total cache hits across whole, range, and handle lookups.
    pub fn total_hits(&self) -> u64 {
        self.whole_hits
            .saturating_add(self.range_hits)
            .saturating_add(self.handle_hits)
    }

    /// Total cache misses across whole, range, and handle lookups.
    pub fn total_misses(&self) -> u64 {
        self.whole_misses
            .saturating_add(self.range_misses)
            .saturating_add(self.handle_misses)
    }

    /// Returns window delta `self - before` for counters (`resident_*` remains instantaneous).
    pub fn since(&self, before: &Self) -> Self {
        let pf_stored = self
            .prefetched_stored_bytes
            .saturating_sub(before.prefetched_stored_bytes);
        let pf_used = self
            .prefetched_used_bytes
            .saturating_sub(before.prefetched_used_bytes)
            .min(pf_stored);
        Self {
            whole_hits: self.whole_hits.saturating_sub(before.whole_hits),
            whole_misses: self.whole_misses.saturating_sub(before.whole_misses),
            range_hits: self.range_hits.saturating_sub(before.range_hits),
            range_misses: self.range_misses.saturating_sub(before.range_misses),
            handle_hits: self.handle_hits.saturating_sub(before.handle_hits),
            handle_misses: self.handle_misses.saturating_sub(before.handle_misses),
            hit_bytes: self.hit_bytes.saturating_sub(before.hit_bytes),
            evictions: self.evictions.saturating_sub(before.evictions),
            evicted_bytes: self.evicted_bytes.saturating_sub(before.evicted_bytes),
            resident_bytes: self.resident_bytes,
            resident_packs: self.resident_packs,
            puts_fg: self.puts_fg.saturating_sub(before.puts_fg),
            puts_fg_bytes: self.puts_fg_bytes.saturating_sub(before.puts_fg_bytes),
            puts_skipped: self.puts_skipped.saturating_sub(before.puts_skipped),
            prefetched_stored_packs: self
                .prefetched_stored_packs
                .saturating_sub(before.prefetched_stored_packs),
            prefetched_stored_bytes: pf_stored,
            prefetched_used_packs: self
                .prefetched_used_packs
                .saturating_sub(before.prefetched_used_packs),
            prefetched_unused_packs: self
                .prefetched_unused_packs
                .saturating_sub(before.prefetched_unused_packs),
            prefetched_used_bytes: pf_used,
            prefetched_unused_bytes: pf_stored.saturating_sub(pf_used),
            prefetched_hit_bytes_served: self
                .prefetched_hit_bytes_served
                .saturating_sub(before.prefetched_hit_bytes_served),
            attribution_folded_evictions: self
                .attribution_folded_evictions
                .saturating_sub(before.attribution_folded_evictions),
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct PackAttr {
    origin: PackOrigin,
    pack_len: u64,
    used_mask: u128,
    ever_hit: bool,
    gen: u64,
}

impl PackAttr {
    fn slice_mask(pack_len: u64, offset: usize, len: usize) -> u128 {
        if pack_len == 0 || len == 0 {
            return 0;
        }
        let start = offset as u64;
        let end = (offset.saturating_add(len) as u64).min(pack_len);
        if end <= start {
            return 0;
        }
        let b0 = ((start as u128 * 128) / pack_len as u128).min(127) as u32;
        let b1 = (((end - 1) as u128 * 128) / pack_len as u128).min(127) as u32;
        let mut mask = 0u128;
        for b in b0..=b1 {
            mask |= 1u128 << b;
        }
        mask
    }

    fn unique_used_bytes(&self) -> u64 {
        if self.origin != PackOrigin::Prefetched || !self.ever_hit || self.pack_len == 0 {
            return 0;
        }
        if self.used_mask == u128::MAX {
            return self.pack_len;
        }
        let bits = self.used_mask.count_ones() as u64;
        ((bits as u128 * self.pack_len as u128).div_ceil(128) as u64).min(self.pack_len)
    }
}

#[derive(Debug, Default)]
struct AttributionState {
    entries: HashMap<[u8; 32], PackAttr>,
    order: VecDeque<(u64, [u8; 32])>,
    next_gen: u64,
    prefetched_stored_packs: u64,
    prefetched_stored_bytes: u64,
    retired_prefetched_used_packs: u64,
    retired_prefetched_unused_packs: u64,
    retired_prefetched_used_bytes: u64,
    folded_evictions: u64,
}

impl AttributionState {
    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.prefetched_stored_packs = 0;
        self.prefetched_stored_bytes = 0;
        self.retired_prefetched_used_packs = 0;
        self.retired_prefetched_unused_packs = 0;
        self.retired_prefetched_used_bytes = 0;
        self.folded_evictions = 0;
    }

    fn fold_removed(&mut self, attr: PackAttr) {
        if attr.origin == PackOrigin::Prefetched {
            if attr.ever_hit {
                self.retired_prefetched_used_packs += 1;
                self.retired_prefetched_used_bytes = self
                    .retired_prefetched_used_bytes
                    .saturating_add(attr.unique_used_bytes());
            } else {
                self.retired_prefetched_unused_packs += 1;
            }
            self.folded_evictions += 1;
        }
    }

    fn prune_dead(&mut self) {
        if self.order.len() <= self.entries.len().saturating_mul(2)
            && self.order.len() < MAX_TRACKED_PACKS
        {
            return;
        }
        self.order.retain(|(gen, digest)| {
            self.entries
                .get(digest)
                .is_some_and(|entry| entry.gen == *gen)
        });
    }

    fn insert(&mut self, digest: [u8; 32], origin: PackOrigin, pack_len: u64) {
        if let Some(existing) = self.entries.get_mut(&digest) {
            if origin == PackOrigin::Foreground && existing.origin == PackOrigin::PreExisting {
                existing.origin = PackOrigin::Foreground;
            }
            if existing.origin == PackOrigin::Prefetched && existing.pack_len != pack_len {
                self.prefetched_stored_bytes = self
                    .prefetched_stored_bytes
                    .saturating_sub(existing.pack_len)
                    .saturating_add(pack_len);
            }
            existing.pack_len = pack_len;
            return;
        }
        while self.entries.len() >= MAX_TRACKED_PACKS {
            let Some((old_gen, old_digest)) = self.order.pop_front() else {
                break;
            };
            if self
                .entries
                .get(&old_digest)
                .is_some_and(|e| e.gen == old_gen)
            {
                if let Some(attr) = self.entries.remove(&old_digest) {
                    self.fold_removed(attr);
                }
            }
        }
        self.next_gen = self.next_gen.wrapping_add(1);
        let gen = self.next_gen;
        if origin == PackOrigin::Prefetched {
            self.prefetched_stored_packs = self.prefetched_stored_packs.saturating_add(1);
            self.prefetched_stored_bytes = self.prefetched_stored_bytes.saturating_add(pack_len);
        }
        self.entries.insert(
            digest,
            PackAttr {
                origin,
                pack_len,
                used_mask: 0,
                ever_hit: false,
                gen,
            },
        );
        self.order.push_back((gen, digest));
        self.prune_dead();
    }

    fn remove(&mut self, digest: &[u8; 32]) {
        if let Some(attr) = self.entries.remove(digest) {
            self.fold_removed(attr);
        }
        self.prune_dead();
    }

    fn record_hit(
        &mut self,
        digest: &[u8; 32],
        pack_len: u64,
        offset: usize,
        len: usize,
    ) -> Option<u64> {
        let entry = self.entries.get_mut(digest)?;
        if entry.origin != PackOrigin::Prefetched {
            return None;
        }
        entry.ever_hit = true;
        entry.used_mask |= PackAttr::slice_mask(pack_len, offset, len);
        Some(len as u64)
    }
}

/// Bounded, toggleable shared `PackCache` attribution collector.
#[derive(Debug)]
pub(crate) struct PackCacheStats {
    enabled: AtomicBool,
    whole_hits: AtomicU64,
    whole_misses: AtomicU64,
    range_hits: AtomicU64,
    range_misses: AtomicU64,
    handle_hits: AtomicU64,
    handle_misses: AtomicU64,
    hit_bytes: AtomicU64,
    evictions: AtomicU64,
    evicted_bytes: AtomicU64,
    puts_fg: AtomicU64,
    puts_fg_bytes: AtomicU64,
    puts_skipped: AtomicU64,
    prefetched_hit_bytes_served: AtomicU64,
    attribution: Mutex<AttributionState>,
}

impl PackCacheStats {
    pub(crate) fn new(enabled: bool) -> Self {
        Self {
            enabled: AtomicBool::new(enabled),
            whole_hits: AtomicU64::new(0),
            whole_misses: AtomicU64::new(0),
            range_hits: AtomicU64::new(0),
            range_misses: AtomicU64::new(0),
            handle_hits: AtomicU64::new(0),
            handle_misses: AtomicU64::new(0),
            hit_bytes: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            evicted_bytes: AtomicU64::new(0),
            puts_fg: AtomicU64::new(0),
            puts_fg_bytes: AtomicU64::new(0),
            puts_skipped: AtomicU64::new(0),
            prefetched_hit_bytes_served: AtomicU64::new(0),
            attribution: Mutex::new(AttributionState::default()),
        }
    }

    #[inline]
    pub(crate) fn enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    pub(crate) fn set_enabled(&self, enabled: bool) {
        self.enabled.store(enabled, Ordering::Relaxed);
        if !enabled {
            if let Ok(mut attr) = self.attribution.lock() {
                attr.clear();
                self.prefetched_hit_bytes_served.store(0, Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn reset(&self) {
        for c in [
            &self.whole_hits,
            &self.whole_misses,
            &self.range_hits,
            &self.range_misses,
            &self.handle_hits,
            &self.handle_misses,
            &self.hit_bytes,
            &self.evictions,
            &self.evicted_bytes,
            &self.puts_fg,
            &self.puts_fg_bytes,
            &self.puts_skipped,
            &self.prefetched_hit_bytes_served,
        ] {
            c.store(0, Ordering::Relaxed);
        }
        if let Ok(mut attr) = self.attribution.lock() {
            attr.clear();
        }
    }

    pub(crate) fn record_insert(&self, digest: [u8; 32], origin: PackOrigin, size: u64) {
        if !self.enabled() {
            return;
        }
        if origin == PackOrigin::Foreground {
            self.puts_fg.fetch_add(1, Ordering::Relaxed);
            self.puts_fg_bytes.fetch_add(size, Ordering::Relaxed);
        }
        if let Ok(mut attr) = self.attribution.lock() {
            attr.insert(digest, origin, size);
        }
    }

    pub(crate) fn record_put_skipped(&self) {
        if self.enabled() {
            self.puts_skipped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_eviction(&self, digest: &[u8; 32], size: u64) {
        if !self.enabled() {
            return;
        }
        self.evictions.fetch_add(1, Ordering::Relaxed);
        self.evicted_bytes.fetch_add(size, Ordering::Relaxed);
        if let Ok(mut attr) = self.attribution.lock() {
            attr.remove(digest);
        }
    }

    pub(crate) fn record_removal(&self, digest: &[u8; 32]) {
        if !self.enabled() {
            return;
        }
        if let Ok(mut attr) = self.attribution.lock() {
            attr.remove(digest);
        }
    }

    pub(crate) fn record_whole_hit(&self, digest: &[u8; 32], len: usize) {
        if !self.enabled() {
            return;
        }
        self.whole_hits.fetch_add(1, Ordering::Relaxed);
        self.hit_bytes.fetch_add(len as u64, Ordering::Relaxed);
        if let Ok(mut attr) = self.attribution.lock() {
            if let Some(served) = attr.record_hit(digest, len as u64, 0, len) {
                self.prefetched_hit_bytes_served
                    .fetch_add(served, Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn record_whole_miss(&self) {
        if self.enabled() {
            self.whole_misses.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_range_hit(
        &self,
        digest: &[u8; 32],
        pack_len: usize,
        offset: usize,
        len: usize,
    ) {
        if !self.enabled() {
            return;
        }
        self.range_hits.fetch_add(1, Ordering::Relaxed);
        self.hit_bytes.fetch_add(len as u64, Ordering::Relaxed);
        if let Ok(mut attr) = self.attribution.lock() {
            if let Some(served) = attr.record_hit(digest, pack_len as u64, offset, len) {
                self.prefetched_hit_bytes_served
                    .fetch_add(served, Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn record_ranges_hit(
        &self,
        digest: &[u8; 32],
        pack_len: usize,
        spans: &[(usize, usize)],
    ) {
        if !self.enabled() {
            return;
        }
        let total: usize = spans.iter().map(|&(_, len)| len).sum();
        self.range_hits.fetch_add(1, Ordering::Relaxed);
        self.hit_bytes.fetch_add(total as u64, Ordering::Relaxed);
        if let Ok(mut attr) = self.attribution.lock() {
            let mut served_total = 0u64;
            for &(offset, len) in spans {
                if let Some(s) = attr.record_hit(digest, pack_len as u64, offset, len) {
                    served_total = served_total.saturating_add(s);
                }
            }
            if served_total > 0 {
                self.prefetched_hit_bytes_served
                    .fetch_add(served_total, Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn record_range_miss(&self) {
        if self.enabled() {
            self.range_misses.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_handle_hit(&self) {
        if self.enabled() {
            self.handle_hits.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_handle_miss(&self) {
        if self.enabled() {
            self.handle_misses.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn record_handle_read(
        &self,
        digest: &[u8; 32],
        pack_len: usize,
        offset: usize,
        len: usize,
    ) {
        if !self.enabled() {
            return;
        }
        self.hit_bytes.fetch_add(len as u64, Ordering::Relaxed);
        if let Ok(mut attr) = self.attribution.lock() {
            if let Some(served) = attr.record_hit(digest, pack_len as u64, offset, len) {
                self.prefetched_hit_bytes_served
                    .fetch_add(served, Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn snapshot(
        &self,
        resident_bytes: u64,
        resident_packs: u64,
    ) -> PackCacheMetricsSnapshot {
        let mut used_packs = 0u64;
        let mut unused_packs = 0u64;
        let mut used_bytes = 0u64;
        let mut folded_evictions = 0u64;
        let mut stored_packs = 0u64;
        let mut stored_bytes = 0u64;
        if let Ok(attr) = self.attribution.lock() {
            stored_packs = attr.prefetched_stored_packs;
            stored_bytes = attr.prefetched_stored_bytes;
            used_packs = attr.retired_prefetched_used_packs;
            unused_packs = attr.retired_prefetched_unused_packs;
            used_bytes = attr.retired_prefetched_used_bytes;
            folded_evictions = attr.folded_evictions;
            for entry in attr.entries.values() {
                if entry.origin == PackOrigin::Prefetched {
                    used_bytes = used_bytes.saturating_add(entry.unique_used_bytes());
                    if entry.ever_hit {
                        used_packs = used_packs.saturating_add(1);
                    } else {
                        unused_packs = unused_packs.saturating_add(1);
                    }
                }
            }
        }
        let used_bytes = used_bytes.min(stored_bytes);
        PackCacheMetricsSnapshot {
            whole_hits: self.whole_hits.load(Ordering::Relaxed),
            whole_misses: self.whole_misses.load(Ordering::Relaxed),
            range_hits: self.range_hits.load(Ordering::Relaxed),
            range_misses: self.range_misses.load(Ordering::Relaxed),
            handle_hits: self.handle_hits.load(Ordering::Relaxed),
            handle_misses: self.handle_misses.load(Ordering::Relaxed),
            hit_bytes: self.hit_bytes.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            evicted_bytes: self.evicted_bytes.load(Ordering::Relaxed),
            resident_bytes,
            resident_packs,
            puts_fg: self.puts_fg.load(Ordering::Relaxed),
            puts_fg_bytes: self.puts_fg_bytes.load(Ordering::Relaxed),
            puts_skipped: self.puts_skipped.load(Ordering::Relaxed),
            prefetched_stored_packs: stored_packs,
            prefetched_stored_bytes: stored_bytes,
            prefetched_used_packs: used_packs,
            prefetched_unused_packs: unused_packs,
            prefetched_used_bytes: used_bytes,
            prefetched_unused_bytes: stored_bytes.saturating_sub(used_bytes),
            prefetched_hit_bytes_served: self.prefetched_hit_bytes_served.load(Ordering::Relaxed),
            attribution_folded_evictions: folded_evictions,
        }
    }
}
