//! Integration tests for toggleable Cloudflare read, PackCache, Range,
//! prefetch attribution, concurrent duplicate download, and reconciliation metrics.

#[path = "cloudflare/mock_server.rs"]
mod mock_server;

use layerfs_content::{ObjectId, ObjectRole};
use layerfs_history::HistoryCatalogConfig;
use layerfs_persistence::{
    CloudflareHandles, CloudflareR2Config, CloudflareReadPolicy, CloudflareSelection,
    PackCacheMetricsSnapshot,
};
use layerfs_storage::location::{ObjectLocation, PackDomain, PackInfo};
use layerfs_storage::pack::{assemble, build_group, PackLane};
use layerfs_storage::port::{
    AcquiredPackRead, GroupRead, GroupReadAnswer, PackPersistence, PackRange, PackReadChoice,
    PackReadPlan, PersistenceError, Publication, PublishedPack, Reserve,
};
use layerfs_storage::StoragePolicy;
use mock_server::MockServers;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(1);
        let p = std::env::temp_dir().join(format!(
            "layerfs-cf-read-metrics-{}-{}-{label}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn make_selection(
    srv: &MockServers,
    cache_dir: &Path,
    prefetch: usize,
    metrics_enabled: bool,
) -> CloudflareSelection {
    let mut sel = CloudflareSelection::new(
        &srv.worker_url,
        "metrics-store",
        "secret-worker-token-xyz",
        CloudflareR2Config {
            endpoint: srv.r2_endpoint.clone(),
            bucket: "layerfs-packs".to_owned(),
            prefix: String::new(),
            region: "auto".to_owned(),
            access_key: "secret-ak-123".to_owned(),
            secret_key: "secret-sk-456".to_owned(),
            allow_tls: false,
            allow_endpoint_path: true,
        },
        cache_dir,
    );
    sel.prefetch_max_packs = prefetch;
    sel.enable_read_metrics = metrics_enabled;
    sel
}

fn build_pack(
    pack_id: i64,
    domain: PackDomain,
    lane: PackLane,
    groups: usize,
    payload_bytes: usize,
    seed: u8,
) -> (PublishedPack, Vec<PackRange>, Vec<u8>) {
    let mut built = Vec::with_capacity(groups);
    for g in 0..groups {
        let mut rec = Vec::with_capacity(payload_bytes);
        rec.push(0);
        for i in 1..payload_bytes {
            rec.push(seed.wrapping_add(g as u8).wrapping_add((i % 241) as u8));
        }
        built.push(build_group(lane, &[rec], None).unwrap());
    }
    let body = assemble(lane, &built).unwrap();
    let header = layerfs_storage::pack::layout::parse_directory_header(&body, body.len()).unwrap();
    let views = layerfs_storage::pack::layout::directory_group_views(&body, header).unwrap();
    let ranges = views
        .into_iter()
        .map(|v| PackRange {
            offset: v.start,
            length: v.end - v.start,
        })
        .collect();
    let pack = PublishedPack::seal(pack_id, domain, Arc::new(body.clone()));
    (pack, ranges, body)
}

use std::sync::Arc;

struct SelectRanges(Option<Vec<PackRange>>);

impl PackReadPlan for SelectRanges {
    fn select(
        &mut self,
        _info: PackInfo,
        _prefix: &[u8],
    ) -> Result<PackReadChoice, PersistenceError> {
        self.0
            .take()
            .map(PackReadChoice::Ranges)
            .ok_or(PersistenceError::Malformed)
    }
}

struct SelectWhole;

impl PackReadPlan for SelectWhole {
    fn select(
        &mut self,
        _info: PackInfo,
        _prefix: &[u8],
    ) -> Result<PackReadChoice, PersistenceError> {
        Ok(PackReadChoice::Whole)
    }
}

#[test]
fn metrics_switch_off_and_runtime_toggle() {
    let srv = MockServers::start();
    let dir_a = TempDir::new("off-a");
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"metrics-off-binding".to_vec(),
        cursor_key: [0x11; 32],
    };
    let h_a = CloudflareHandles::create(
        &make_selection(&srv, dir_a.path(), 0, false),
        StoragePolicy::default(),
        &cfg,
    )
    .unwrap();
    let resv = h_a
        .storage
        .reserve(Reserve {
            packs: 1,
            ordinals: 0,
        })
        .unwrap();
    let (pack, _, _) = build_pack(
        resv.first_pack_id,
        PackDomain::Metadata,
        PackLane::Ordinary,
        2,
        2048,
        7,
    );
    h_a.storage
        .publish(&Publication {
            packs: vec![pack],
            ..Publication::default()
        })
        .unwrap();
    let off = h_a.storage.read_metrics();
    assert!(!off.enabled);
    assert_eq!(off.total_r2_requests(), 0);
    assert_eq!(off.cache, PackCacheMetricsSnapshot::default());

    h_a.storage.set_read_metrics_enabled(true);
    assert!(h_a.storage.read_metrics_enabled());
    let mut out = Vec::new();
    h_a.storage
        .read_packs(&[resv.first_pack_id], &mut out)
        .unwrap();
    let on = h_a.storage.read_metrics();
    assert!(on.enabled);
    assert_eq!(on.cache.whole_hits, 1);
    assert_eq!(on.fg_whole_requests, 0);

    h_a.storage.reset_read_metrics();
    let reset = h_a.storage.read_metrics();
    assert_eq!(reset.cache.whole_hits, 0);
    h_a.storage.set_read_metrics_enabled(false);
    assert!(!h_a.storage.read_metrics().enabled);
    h_a.close();
}

#[test]
fn whole_range_cache_hit_miss_and_server_reconciliation() {
    let srv = MockServers::start();
    let dir_a = TempDir::new("recon-a");
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"metrics-recon-binding".to_vec(),
        cursor_key: [0x22; 32],
    };
    let h_a = CloudflareHandles::create(
        &make_selection(&srv, dir_a.path(), 0, false),
        StoragePolicy::default(),
        &cfg,
    )
    .unwrap();
    let resv = h_a
        .storage
        .reserve(Reserve {
            packs: 3,
            ordinals: 0,
        })
        .unwrap();
    let (p_small, _sr_small, b_small) = build_pack(
        resv.first_pack_id,
        PackDomain::Metadata,
        PackLane::Ordinary,
        4,
        4096,
        0x10,
    );
    let (p_big, r_big, b_big) = build_pack(
        resv.first_pack_id + 1,
        PackDomain::Payload,
        PackLane::Singleton,
        1,
        280 * 1024,
        0x20,
    );
    assert!(b_big.len() > layerfs_storage::policy::PACK_LIMIT);
    let (p_dense, r_dense, b_dense) = build_pack(
        resv.first_pack_id + 2,
        PackDomain::Payload,
        PackLane::WholeFile,
        8,
        16 * 1024,
        0x30,
    );
    let p_dense_info = p_dense.info();
    h_a.storage
        .publish(&Publication {
            packs: vec![p_small, p_big, p_dense],
            ..Publication::default()
        })
        .unwrap();
    h_a.close();

    let r2_gets_0 = srv.state.lock().unwrap().r2_gets;
    let dir_b = TempDir::new("recon-b");
    let h_b = CloudflareHandles::open_read_only(
        &make_selection(&srv, dir_b.path(), 0, true),
        &cfg.binding_key,
        cfg.cursor_key,
    )
    .unwrap();

    // 1. Cold whole-pack read -> miss + 1 R2 whole GET.
    let mut out = Vec::new();
    h_b.storage
        .read_packs(&[resv.first_pack_id], &mut out)
        .unwrap();
    assert_eq!(out[0].body(), b_small.as_slice());
    let m1 = h_b.storage.read_metrics();
    assert_eq!(m1.fg_whole_requests, 1);
    assert_eq!(m1.fg_whole_bytes, b_small.len() as u64);
    assert_eq!(m1.fg_whole_latency.count, 1);
    assert_eq!(m1.cache.whole_misses, 1);
    assert_eq!(m1.cache.whole_hits, 0);
    assert_eq!(m1.s3.get_requests, 1);

    // 2. Warm whole-pack read -> PackCache hit, 0 extra R2 GETs.
    h_b.storage
        .read_packs(&[resv.first_pack_id], &mut out)
        .unwrap();
    let m2 = h_b.storage.read_metrics();
    assert_eq!(m2.fg_whole_requests, 1);
    assert_eq!(m2.cache.whole_hits, 1);
    assert_eq!(m2.cache.hit_bytes, b_small.len() as u64);

    // 3. Cold > PACK_LIMIT singleton read_scoped_pack -> Range GET + catalog directory hit.
    let mut plan = SelectRanges(Some(vec![r_big[0]]));
    let acq = h_b
        .storage
        .read_scoped_pack(resv.first_pack_id + 1, &mut plan)
        .unwrap();
    let AcquiredPackRead::Units(u) = acq else {
        panic!("expected Units");
    };
    assert_eq!(
        u.into_parts().2[0].1.as_slice(),
        &b_big[r_big[0].offset..r_big[0].offset + r_big[0].length]
    );
    let m3 = h_b.storage.read_metrics();
    assert_eq!(m3.fg_range_requests, 1);
    assert_eq!(m3.fg_range_bytes, r_big[0].length as u64);
    assert_eq!(m3.fg_range_latency.count, 1);
    assert!(m3.catalog_directory_hits >= 1);
    assert!(m3.catalog_directory_bytes > 0);
    assert_eq!(m3.s3.range_requests, 1);

    // 4. Whole acquisition of > PACK_LIMIT populates PackCache, then handle hit serves next scoped read.
    let mut whole_plan = SelectWhole;
    let acq_w = h_b
        .storage
        .read_scoped_pack(resv.first_pack_id + 1, &mut whole_plan)
        .unwrap();
    assert!(matches!(acq_w, AcquiredPackRead::Whole(_)));
    let mut plan_hit = SelectRanges(Some(vec![r_big[0]]));
    let _ = h_b
        .storage
        .read_scoped_pack(resv.first_pack_id + 1, &mut plan_hit)
        .unwrap();
    let m4 = h_b.storage.read_metrics();
    assert!(m4.cache.handle_hits >= 1);

    // 5. Dense multi-range GroupRead (>=3 spans, >=50% pack) promotes to WholeForRanges.
    let mut g_ans = Vec::new();
    h_b.storage
        .read_groups_classified(
            &[GroupRead {
                pack: p_dense_info,
                ranges: vec![r_dense[0], r_dense[2], r_dense[4], r_dense[5], r_dense[7]],
            }],
            &mut g_ans,
        )
        .unwrap();
    assert!(matches!(g_ans[0].as_ref().unwrap(), GroupReadAnswer::Ranges(v) if v.len() == 5));
    let m5 = h_b.storage.read_metrics();
    assert_eq!(m5.fg_range_to_whole_promotions, 1);
    assert!(!b_dense.is_empty());

    // Reconcile total client R2 GETs against controlled mock server R2 GETs.
    let r2_gets_1 = srv.state.lock().unwrap().r2_gets;
    assert_eq!(
        m5.total_r2_get_requests(),
        (r2_gets_1 - r2_gets_0) as u64,
        "client R2 GETs must reconcile 1:1 with server R2 GETs"
    );
    assert_eq!(m5.total_r2_get_requests(), m5.s3.get_requests);
    assert_eq!(m5.fg_range_requests, m5.s3.range_requests);
    h_b.close();
}

#[test]
fn prefetch_attribution_used_vs_unused_bytes_and_privacy() {
    let srv = MockServers::start();
    let dir_a = TempDir::new("pf-attr-a");
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"pf-attr-binding".to_vec(),
        cursor_key: [0x33; 32],
    };
    let h_a = CloudflareHandles::create(
        &make_selection(&srv, dir_a.path(), 0, false),
        StoragePolicy::default(),
        &cfg,
    )
    .unwrap();
    let count = 4usize;
    let resv = h_a
        .storage
        .reserve(Reserve {
            packs: count,
            ordinals: 0,
        })
        .unwrap();
    let mut packs = Vec::with_capacity(count);
    let mut infos = Vec::with_capacity(count);
    let mut all_ranges = Vec::with_capacity(count);
    let mut objects = Vec::with_capacity(count);
    for i in 0..count {
        let pid = resv.first_pack_id + i as i64;
        let (p, r, _b) = build_pack(
            pid,
            PackDomain::Metadata,
            PackLane::Ordinary,
            4,
            4096,
            (i + 1) as u8,
        );
        let oid = ObjectId::for_bytes(format!("pf-attr-{i}").as_bytes());
        objects.push(ObjectLocation {
            object_id: oid,
            role: ObjectRole::InodeLeaf,
            canonical_length: 4096,
            pack_id: pid,
            group_number: 0,
            record_number: 0,
            base: None,
        });
        infos.push(p.info());
        all_ranges.push(r);
        packs.push(p);
    }
    h_a.storage
        .publish(&Publication {
            packs,
            objects,
            ..Publication::default()
        })
        .unwrap();
    h_a.close();

    let dir_b = TempDir::new("pf-attr-b");
    let sel_b = make_selection(&srv, dir_b.path(), count, true);
    let h_b = CloudflareHandles::open_read_only(&sel_b, &cfg.binding_key, cfg.cursor_key).unwrap();

    // Wait for background prefetch to finish caching all 4 packs.
    let deadline = Instant::now() + Duration::from_secs(3);
    while h_b.storage.read_metrics().cache.prefetched_stored_packs < count as u64
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(5));
    }
    let m_pf = h_b.storage.read_metrics();
    assert_eq!(m_pf.bg_prefetch_requests, count as u64);
    assert_eq!(m_pf.bg_prefetch_packs_completed, count as u64);
    assert_eq!(m_pf.fg_whole_requests, 0);
    assert_eq!(m_pf.cache.prefetched_unused_packs, count as u64);
    assert_eq!(m_pf.cache.prefetched_used_bytes, 0);
    assert_eq!(
        m_pf.cache.prefetched_unused_bytes,
        m_pf.cache.prefetched_stored_bytes
    );

    // Foreground reads pack 0 whole and only range 0 of pack 1; packs 2 & 3 remain unused.
    let mut out = Vec::new();
    h_b.storage
        .read_packs(&[resv.first_pack_id], &mut out)
        .unwrap();
    let mut ans = Vec::new();
    h_b.storage
        .read_groups_classified(
            &[GroupRead {
                pack: infos[1],
                ranges: vec![all_ranges[1][0]],
            }],
            &mut ans,
        )
        .unwrap();
    assert!(ans[0].is_ok());

    let m_after = h_b.storage.read_metrics();
    assert_eq!(
        m_after.fg_whole_requests, 0,
        "all fg reads hit prefetched PackCache"
    );
    assert_eq!(m_after.fg_range_requests, 0);
    assert_eq!(m_after.cache.prefetched_used_packs, 2);
    assert_eq!(m_after.cache.prefetched_unused_packs, 2);
    assert!(m_after.cache.prefetched_used_bytes > infos[0].length as u64);
    assert!(m_after.cache.prefetched_used_bytes < m_after.cache.prefetched_stored_bytes);
    assert_eq!(
        m_after.cache.prefetched_used_bytes + m_after.cache.prefetched_unused_bytes,
        m_after.cache.prefetched_stored_bytes
    );

    // Verify zero leakage of paths, pack digests, tokens, or credentials.
    let debug_str = format!("{m_after:?}");
    let mut pack0_hex = String::with_capacity(64);
    for b in infos[0].key.as_bytes() {
        use std::fmt::Write;
        let _ = write!(pack0_hex, "{b:02x}");
    }
    for forbidden in [
        "secret-worker-token-xyz",
        "secret-ak-123",
        "secret-sk-456",
        "metrics-store",
        &dir_b.path().display().to_string(),
        &pack0_hex,
    ] {
        assert!(
            !debug_str.contains(forbidden),
            "metrics output leaked forbidden string {forbidden:?}"
        );
    }
    // Remove prefetched (unread) pack 2's cache file on disk to exercise get_cached_file's
    // NotFound removal -> `record_removal` path, then re-read via foreground and verify
    // prefetched pack/byte invariants still hold (`used + unused == stored`).
    let mut pack2_hex = String::with_capacity(64);
    for b in infos[2].key.as_bytes() {
        use std::fmt::Write;
        let _ = write!(pack2_hex, "{b:02x}");
    }
    let pack2_name = format!("{pack2_hex}.pack");
    fn remove_pack_recursive(dir: &Path, target: &str) -> bool {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return false;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() && remove_pack_recursive(&p, target) {
                return true;
            }
            if p.file_name().and_then(|s| s.to_str()) == Some(target) {
                std::fs::remove_file(&p).unwrap();
                return true;
            }
        }
        false
    }
    assert!(
        remove_pack_recursive(dir_b.path(), &pack2_name),
        "expected cached prefetched pack2 file on disk"
    );
    h_b.storage
        .read_packs(&[resv.first_pack_id + 2], &mut out)
        .unwrap();
    let m_removed = h_b.storage.read_metrics();
    assert_eq!(
        m_removed.cache.prefetched_used_packs + m_removed.cache.prefetched_unused_packs,
        m_removed.cache.prefetched_stored_packs
    );
    assert_eq!(
        m_removed.cache.prefetched_used_bytes + m_removed.cache.prefetched_unused_bytes,
        m_removed.cache.prefetched_stored_bytes
    );

    h_b.close();
}

#[test]
fn concurrent_duplicate_downloads_and_prefetch_wait_coalescing() {
    for &coalesce in &[false, true] {
        let srv = MockServers::start();
        let dir_a = TempDir::new(&format!("dup-a-{coalesce}"));
        let cfg = HistoryCatalogConfig {
            incarnation: 1,
            binding_key: b"dup-binding".to_vec(),
            cursor_key: [0x44; 32],
        };
        let h_a = CloudflareHandles::create(
            &make_selection(&srv, dir_a.path(), 0, false),
            StoragePolicy::default(),
            &cfg,
        )
        .unwrap();
        let resv = h_a
            .storage
            .reserve(Reserve {
                packs: 1,
                ordinals: 0,
            })
            .unwrap();
        let (p, _, body) = build_pack(
            resv.first_pack_id,
            PackDomain::Metadata,
            PackLane::Ordinary,
            4,
            4096,
            0x77,
        );
        h_a.storage
            .publish(&Publication {
                packs: vec![p],
                ..Publication::default()
            })
            .unwrap();
        h_a.close();

        // Inject 60ms R2 GET delay so prefetch is actively in flight when fg reads.
        srv.state.lock().unwrap().r2_delay = Duration::from_millis(60);
        let gets_before = srv.state.lock().unwrap().r2_gets;
        let started_before = srv.state.lock().unwrap().r2_started_gets;

        let dir_b = TempDir::new(&format!("dup-b-{coalesce}"));
        let mut sel_b = make_selection(&srv, dir_b.path(), 1, true);
        sel_b.read_policy = if coalesce {
            CloudflareReadPolicy::Coordinated
        } else {
            CloudflareReadPolicy::Legacy
        };
        let h_b =
            CloudflareHandles::open_read_only(&sel_b, &cfg.binding_key, cfg.cursor_key).unwrap();
        // Wait until prefetch has actually started its R2 GET (before the 60ms delay finishes).
        let deadline = Instant::now() + Duration::from_secs(2);
        while srv.state.lock().unwrap().r2_started_gets == started_before
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(1));
        }

        let mut out = Vec::new();
        h_b.storage
            .read_packs(&[resv.first_pack_id], &mut out)
            .unwrap();
        assert_eq!(out[0].body(), body.as_slice());

        // Let prefetch finish if still running, then close.
        let finish_dl = Instant::now() + Duration::from_secs(2);
        while (h_b.storage.read_metrics().bg_prefetch_packs_completed
            + h_b.storage.read_metrics().bg_prefetch_skipped_active)
            == 0
            && Instant::now() < finish_dl
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        let m = h_b.storage.read_metrics();
        let gets_delta = srv.state.lock().unwrap().r2_gets - gets_before;

        if !coalesce {
            assert!(
                m.concurrent_dup_fg_prefetch >= 1 && m.duplicate_pack_downloads >= 1,
                "expected concurrent duplicate download with prefetch, got {m:?}"
            );
            assert_eq!(gets_delta, 2);
        } else {
            assert!(
                m.fg_coalesced_waits >= 1 && m.fg_coalesced_hits >= 1,
                "expected prefetch wait hit when coalescing, got {m:?}"
            );
            assert_eq!(m.fg_whole_requests, 0);
            assert_eq!(gets_delta, 1);
        }
        h_b.close();
    }
}

#[test]
fn attribution_survives_cache_eviction_and_reinsertion_churn_without_premature_drop() {
    let srv = MockServers::start();
    let dir_a = TempDir::new("churn-a");
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"churn-binding".to_vec(),
        cursor_key: [0x66; 32],
    };
    let h_a = CloudflareHandles::create(
        &make_selection(&srv, dir_a.path(), 0, false),
        StoragePolicy::default(),
        &cfg,
    )
    .unwrap();
    let count = 6usize;
    let resv = h_a
        .storage
        .reserve(Reserve {
            packs: count,
            ordinals: 0,
        })
        .unwrap();
    let mut packs = Vec::with_capacity(count);
    let mut objects = Vec::with_capacity(count);
    let mut pack_len = 0usize;
    for i in 0..count {
        let pid = resv.first_pack_id + i as i64;
        let (p, _, body) = build_pack(
            pid,
            PackDomain::Metadata,
            PackLane::Ordinary,
            2,
            16 * 1024,
            (i + 10) as u8,
        );
        pack_len = body.len();
        objects.push(ObjectLocation {
            object_id: ObjectId::for_bytes(format!("churn-{i}").as_bytes()),
            role: ObjectRole::InodeLeaf,
            canonical_length: 16 * 1024,
            pack_id: pid,
            group_number: 0,
            record_number: 0,
            base: None,
        });
        packs.push(p);
    }
    h_a.storage
        .publish(&Publication {
            packs,
            objects,
            ..Publication::default()
        })
        .unwrap();
    h_a.close();

    // Small cache capacity forces repeated LRU eviction and re-insertion churn on Pack 0.
    let dir_b = TempDir::new("churn-b");
    let mut sel_b = make_selection(&srv, dir_b.path(), 0, true);
    sel_b.pack_cache_max_bytes = (pack_len as u64) * 3;
    let h_b = CloudflareHandles::open_read_only(&sel_b, &cfg.binding_key, cfg.cursor_key).unwrap();
    let mut out = Vec::new();
    for round in 0..3 {
        for i in 0..count {
            h_b.storage
                .read_packs(&[resv.first_pack_id + i as i64], &mut out)
                .unwrap();
        }
        // Re-insert pack 0 after eviction, then read it again to prove it stays cached.
        h_b.storage
            .read_packs(&[resv.first_pack_id], &mut out)
            .unwrap();
        h_b.storage
            .read_packs(&[resv.first_pack_id], &mut out)
            .unwrap();
        let m = h_b.storage.read_metrics();
        assert!(
            m.cache.evictions > 0,
            "round {round} should exercise cache eviction churn"
        );
        assert!(
            m.cache.whole_hits > round as u64,
            "re-inserted pack 0 must stay cached and serve hits without premature eviction"
        );
    }
    h_b.close();
}

#[test]
fn missing_pack_records_failure_and_zero_retries() {
    let srv = MockServers::start();
    let dir_a = TempDir::new("fail-a");
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"fail-binding".to_vec(),
        cursor_key: [0x55; 32],
    };
    let h_a = CloudflareHandles::create(
        &make_selection(&srv, dir_a.path(), 0, false),
        StoragePolicy::default(),
        &cfg,
    )
    .unwrap();
    let resv = h_a
        .storage
        .reserve(Reserve {
            packs: 1,
            ordinals: 0,
        })
        .unwrap();
    let (p, _, _) = build_pack(
        resv.first_pack_id,
        PackDomain::Metadata,
        PackLane::Ordinary,
        1,
        1024,
        0x99,
    );
    h_a.storage
        .publish(&Publication {
            packs: vec![p],
            ..Publication::default()
        })
        .unwrap();
    h_a.close();

    // Remove the object from mock R2 so cold read hits 404 Missing.
    srv.state.lock().unwrap().r2_objects.clear();

    let dir_b = TempDir::new("fail-b");
    let h_b = CloudflareHandles::open_read_only(
        &make_selection(&srv, dir_b.path(), 0, true),
        &cfg.binding_key,
        cfg.cursor_key,
    )
    .unwrap();
    let mut out = Vec::new();
    let err = h_b
        .storage
        .read_packs(&[resv.first_pack_id], &mut out)
        .unwrap_err();
    assert_eq!(err, PersistenceError::Missing);

    let m = h_b.storage.read_metrics();
    assert_eq!(m.fg_whole_requests, 1);
    assert_eq!(m.fg_whole_failures, 1);
    assert_eq!(m.fg_whole_retries, 0);
    assert_eq!(m.s3.failures, 1);
    assert_eq!(m.s3.retries, 0);
    h_b.close();
}
