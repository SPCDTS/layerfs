use crate::mock_server::MockServers;
use layerfs_content::{
    EditRecordChange, EditRecordExpected, EditRecordKey, IndexedEditBacking, ObjectId, ObjectRole,
};
use layerfs_history::error::Missing;
use layerfs_history::identity::{
    BranchId, CommitAttempt, HistoryName, LayerId, LayerStackId, NodeId,
};
use layerfs_history::records::{
    CommitMeta, CommitOutcome, CommitRequest, CommitVia, ForkOutcome, ForkRequest, ForkSource,
    GcIntent, GcIntentKind, GcScopeKind, ReserveRequest, StackInitialization,
};
use layerfs_history::{
    CommitStatistics, HistoryCatalog, HistoryCatalogConfig, HistoryError, InitStatistics,
};
use layerfs_persistence::{
    CloudflareHandles, CloudflareR2Config, CloudflareSelection, Fused, Handles, StoreSelection,
};
use layerfs_storage::location::{
    InodeValueRow, LocatedChains, ObjectLocation, PackDomain, SignatureRow,
};
use layerfs_storage::port::acquisition::{Acquisition, Begin};
use layerfs_storage::port::{
    PackPersistence, PersistenceError, Publication, PublishedPack, Reserve,
};
use layerfs_storage::StoragePolicy;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

struct TempDir(std::path::PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(1);
        let p = std::env::temp_dir().join(format!(
            "layerfs-cf-e2e-{}-{}-{label}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn make_selection(srv: &MockServers, cache_dir: &std::path::Path) -> CloudflareSelection {
    let mut sel = CloudflareSelection::new(
        &srv.worker_url,
        "test-store",
        "test-token",
        CloudflareR2Config {
            endpoint: srv.r2_endpoint.clone(),
            bucket: "layerfs-packs".to_owned(),
            prefix: String::new(),
            region: "auto".to_owned(),
            access_key: "test-ak".to_owned(),
            secret_key: "test-sk".to_owned(),
            allow_tls: false,
            allow_endpoint_path: true,
        },
        cache_dir,
    );
    sel.prefetch_max_packs = 16;
    sel
}

fn dummy_pack_bytes() -> Vec<u8> {
    let mut buf = vec![0u8; 4128];
    let len_bytes = (buf.len() as u32).to_le_bytes();
    buf[0..8].copy_from_slice(b"LFPACK\0\0");
    buf[8..12].copy_from_slice(&9u32.to_le_bytes());
    buf[12..16].copy_from_slice(&1u32.to_le_bytes());
    buf[16..20].copy_from_slice(&len_bytes);
    buf[20..24].copy_from_slice(&0u32.to_le_bytes());
    buf
}

#[test]
fn cloudflare_handles_create_open_discover_publish_read_and_history_e2e() {
    let srv = MockServers::start();
    let dir = TempDir::new("e2e1");
    let sel = make_selection(&srv, dir.path());

    // Uninitialized open returns Missing (404).
    let err = CloudflareHandles::binding(&sel).unwrap_err();
    assert_eq!(err, PersistenceError::Missing);

    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"binding-key-01".to_vec(),
        cursor_key: [0x55; 32],
    };
    let handles = CloudflareHandles::create(&sel, StoragePolicy::default(), &cfg).unwrap();

    // Discovery attach returns the same binding_key and opens read-only.
    assert_eq!(CloudflareHandles::binding(&sel).unwrap(), cfg.binding_key);
    let ro = CloudflareHandles::attach_read_only(&sel, cfg.cursor_key).unwrap();
    ro.close();

    // Also verify StoreSelection / Handles polymorphic open works.
    let poly = Handles::open_writable(
        &StoreSelection::Cloudflare(sel.clone()),
        &cfg.binding_key,
        cfg.cursor_key,
    )
    .unwrap();
    assert!(poly.file().is_none());
    poly.close();

    // Reserve + Publish a sealed pack with object, inode value, and signature.
    let reserved = handles
        .storage
        .reserve(Reserve {
            packs: 1,
            ordinals: 1,
        })
        .unwrap();
    assert_eq!(reserved.first_pack_id, 1);
    assert_eq!(reserved.first_ordinal, 1);

    let pack_bytes = Arc::new(dummy_pack_bytes());
    let pack = PublishedPack::seal(
        reserved.first_pack_id,
        PackDomain::Metadata,
        Arc::clone(&pack_bytes),
    );
    let oid = ObjectId::for_bytes(b"obj-1");
    let pub_res = handles
        .storage
        .publish(&Publication {
            packs: vec![pack.clone()],
            objects: vec![ObjectLocation {
                object_id: oid,
                role: ObjectRole::InodeLeaf,
                canonical_length: 12,
                pack_id: reserved.first_pack_id,
                group_number: 0,
                record_number: 0,
                base: None,
            }],
            inode_values: vec![InodeValueRow {
                ordinal: reserved.first_ordinal,
                value: [0x01; 73],
            }],
            signatures: vec![SignatureRow {
                slot: 0,
                stamp: 1,
                object_id: oid,
                signature: [0xab; 32],
            }],
            release_ordinals: None,
        })
        .unwrap();
    assert!(pub_res.lost.is_empty());

    // Read metadata locally (0 network RTTs!)
    let do_before = srv.state.lock().unwrap().do_requests;
    let mut located = Vec::new();
    handles.storage.locate(&[oid], &mut located).unwrap();
    assert_eq!(located.len(), 1);
    assert_eq!(located[0].pack.pack_id, 1);

    let mut chains_rows = Vec::new();
    let mut chains = LocatedChains::default();
    handles
        .storage
        .locate_chains(&[oid], &mut chains_rows, &mut chains)
        .unwrap();
    assert_eq!(chains_rows.len(), 1);

    let mut ivals = Vec::new();
    handles
        .storage
        .inode_values(&[reserved.first_ordinal], &mut ivals)
        .unwrap();
    assert_eq!(ivals.len(), 1);

    let mut sigs = Vec::new();
    handles.storage.signatures(&mut sigs).unwrap();
    assert_eq!(sigs.len(), 1);
    assert_eq!(srv.state.lock().unwrap().do_requests, do_before);

    // Read pack from local write-through cache (0 R2 GETs!)
    let r2_gets_before = srv.state.lock().unwrap().r2_gets;
    let mut read_back = Vec::new();
    handles
        .storage
        .read_packs(&[reserved.first_pack_id], &mut read_back)
        .unwrap();
    assert_eq!(read_back.len(), 1);
    assert_eq!(read_back[0].body(), pack_bytes.as_slice());
    assert_eq!(srv.state.lock().unwrap().r2_gets, r2_gets_before);

    // History: initialize_layerstack -> fork -> 1-RTT fused commit -> Fused::Race fallback!
    let scope = ObjectId::for_bytes(b"scope-1");
    let profile = ObjectId::for_bytes(b"profile-1");
    let gen_root = ObjectId::for_bytes(b"root-0");
    let stack_name = HistoryName::new("proj-alpha").unwrap();
    let stack_id = LayerStackId::from_bytes([0x31; 17]).unwrap();
    let stack = handles
        .history
        .initialize_layerstack(&StackInitialization {
            stack: stack_id,
            name: stack_name,
            scope,
            profile,
            genesis_root: gen_root,
            logical: 100,
        })
        .unwrap();
    assert_eq!(stack.id, stack_id);

    let br_name = HistoryName::new("main-dev").unwrap();
    let br_id = BranchId::named(stack_id, &br_name);
    let snap = handles
        .history
        .fork(&ForkRequest {
            stack: stack_id,
            branch: br_id,
            name: br_name,
            source: ForkSource::Layer(stack.head_layer),
        })
        .unwrap();
    assert_eq!(snap.branch.id, br_id);

    let committer = handles.history.committer();
    let root1 = ObjectId::for_bytes(b"root-1");
    let attempt1 = CommitAttempt::from_slice(&[0x11; 16]).unwrap();
    let req1 = CommitRequest {
        branch: br_id,
        expected_head: None,
        expected_base: stack.head_layer,
        expected_root: gen_root,
        candidate_root: root1,
        profile,
        scope,
        second_parent: None,
        required_head: Some(NodeId::Layer(stack.head_layer)),
        force: false,
        meta: CommitMeta {
            branch: Some(br_id),
            via: CommitVia::Workspace,
            message: None,
            merged_from: None,
            time_ms: 1000,
            statistics: CommitStatistics::default(),
            lww: Vec::new(),
            lww_truncated: false,
            units: Vec::new(),
            displaced: None,
            attempt: Some(attempt1),
            caller: None,
        },
    };
    let out1 = committer.commit(None, stack_id, &req1, &[]).unwrap();
    let c1_id = match out1 {
        layerfs_history::records::CommitOutcome::Committed { record, .. } => record.id,
        _ => panic!("expected Committed"),
    };
    assert_eq!(
        handles
            .history
            .commit_by_attempt(attempt1)
            .unwrap()
            .unwrap()
            .id,
        c1_id
    );

    // Trigger Fused::Race and verify fallback via publish_lane + commit_branch succeeds.
    srv.state.lock().unwrap().force_next_fused_race = true;
    let root2 = ObjectId::for_bytes(b"root-2");
    let attempt2 = CommitAttempt::from_slice(&[0x22; 16]).unwrap();
    let req2 = CommitRequest {
        expected_head: Some(c1_id),
        expected_root: root1,
        candidate_root: root2,
        required_head: Some(NodeId::Commit(c1_id)),
        meta: CommitMeta {
            attempt: Some(attempt2),
            ..req1.meta.clone()
        },
        ..req1
    };
    assert!(matches!(
        committer.commit(None, stack_id, &req2, &[]),
        Err(Fused::Race)
    ));
    let _lane = handles.history.publish_lane().unwrap();
    let out2 = handles.history.commit_branch(&req2).unwrap();
    assert!(matches!(
        out2,
        layerfs_history::records::CommitOutcome::Committed { .. }
    ));
    drop(_lane);

    // Inode reservation + statistics + record_init.
    let resv = handles
        .history
        .reserve_inodes(&ReserveRequest { scope, count: 8 })
        .unwrap();
    assert_eq!(resv.start, 1);
    assert_eq!(resv.count, 8);
    handles
        .history
        .record_init(&InitStatistics {
            entries: 10,
            files: 5,
            bytes: 1000,
            canonical: 1000,
            stored: 500,
            metadata: 200,
            millis: 12,
        })
        .unwrap();
    let stats = handles.history.statistics().unwrap();
    assert!(stats.init.is_some());

    // GC mount register + release + MergeScratch spill.
    let intent = GcIntent {
        op_id: [0x77; 16],
        kind: GcIntentKind::Mount,
        scope_kind: GcScopeKind::Branch,
        scope_id: br_id.as_slice().to_vec(),
        project_id: Some(stack_id.as_slice().to_vec()),
        workspace: None,
        sandbox: Some("sb1".to_owned()),
        machine: Some("m1".to_owned()),
        project: Some("proj-alpha".to_owned()),
        branch: Some("main-dev".to_owned()),
        owner_runtime: None,
        owner_boot: None,
        phase: None,
        machine_incarnation: None,
        sandbox_generation: None,
        uncertain: false,
    };
    let _markers = handles
        .history
        .gc_register_mount(&intent, stack_id, NodeId::Layer(stack.head_layer))
        .unwrap();
    handles.history.gc_release(&intent.op_id).unwrap();

    // Cold-start / wiped-disk auto-rehydration on a new cache_dir!
    let dir2 = TempDir::new("e2e2");
    let sel2 = make_selection(&srv, dir2.path());
    let reopened =
        CloudflareHandles::open_writable(&sel2, &cfg.binding_key, cfg.cursor_key).unwrap();
    assert!(reopened
        .history
        .commit_by_attempt(attempt2)
        .unwrap()
        .is_some());
    // Reading pack after disk wipe falls through to R2 GET and warms new cache!
    let mut packs2 = Vec::new();
    reopened
        .storage
        .read_packs(&[reserved.first_pack_id], &mut packs2)
        .unwrap();
    assert_eq!(packs2[0].body(), pack_bytes.as_slice());
    assert!(srv.state.lock().unwrap().r2_gets > r2_gets_before);

    // 409 compacted on /v1/sync triggers automatic rehydration cleanly.
    srv.state.lock().unwrap().force_next_sync_compacted = true;
    reopened.storage.sync_catalog().unwrap();

    reopened.close();
    handles.close();
    assert!(srv.state.lock().unwrap().lease_heartbeats >= 2);
    assert!(srv.state.lock().unwrap().lease_releases >= 2);

    // Test MergeRecords with Cloudflare scratch.
    let handles2 =
        CloudflareHandles::open_writable(&sel, &cfg.binding_key, cfg.cursor_key).unwrap();
    let mut mr = handles2.storage.merge_scratch().begin().unwrap();
    let big_val = vec![0x5a; 60 * 1024];
    for i in 0..160u32 {
        let mut key_bytes = [0u8; 32];
        key_bytes[..4].copy_from_slice(&i.to_be_bytes());
        let k = EditRecordKey {
            kind: 1,
            key: key_bytes,
        };
        mr.apply(vec![EditRecordChange {
            key: k,
            expected: EditRecordExpected::Missing,
            value: Some(big_val.clone()),
        }])
        .unwrap();
    }
    let k0 = EditRecordKey {
        kind: 1,
        key: [0u8; 32],
    };
    assert!(mr.contains(k0.clone()).unwrap());
    assert_eq!(mr.get(k0).unwrap().as_deref(), Some(big_val.as_slice()));
    assert!(!mr.first_keys(1, None).unwrap().is_empty());
    let _ = mr.end();
    handles2.close();
}

#[test]
fn cloudflare_acquisition_creates_tables_and_reopens_cleanly() {
    let srv = MockServers::start();
    let cache = TempDir::new("acq-cache");
    let sel = make_selection(&srv, cache.path());
    let cfg = HistoryCatalogConfig {
        binding_key: b"cf-acq-binding-key".to_vec(),
        cursor_key: [77u8; 32],
        incarnation: 1,
    };

    let handles = CloudflareHandles::create(&sel, StoragePolicy::default(), &cfg).unwrap();
    let owner = handles
        .acquisition
        .begin(&Begin {
            source_device: 11,
            source_inode: 22,
            stack: [3u8; 16],
            scope: ObjectId::for_bytes(b"cf-acq-scope"),
        })
        .unwrap();
    assert!(handles.acquisition.placement().is_some());
    handles.acquisition.release(owner).unwrap();
    handles.close();

    let reopened =
        CloudflareHandles::open_writable(&sel, &cfg.binding_key, cfg.cursor_key).unwrap();
    let owner2 = reopened
        .acquisition
        .begin(&Begin {
            source_device: 12,
            source_inode: 23,
            stack: [4u8; 16],
            scope: ObjectId::for_bytes(b"cf-acq-scope-2"),
        })
        .unwrap();
    assert!(reopened.acquisition.abandoned(None, 16).unwrap().is_empty());
    reopened.acquisition.release(owner2).unwrap();
    reopened.close();
}

#[test]
fn cloudflare_large_publication_splits_1024_waves_and_fused_maps_conflicts() {
    use layerfs_history::error::{HistoryError, Missing};
    use layerfs_storage::location::PackDomain;

    let srv = MockServers::start();
    let cache = TempDir::new("wave-cache");
    let sel = make_selection(&srv, cache.path());
    let cfg = HistoryCatalogConfig {
        binding_key: b"cf-wave-binding-key".to_vec(),
        cursor_key: [88u8; 32],
        incarnation: 1,
    };

    let handles = CloudflareHandles::create(&sel, StoragePolicy::default(), &cfg).unwrap();
    let resv = handles
        .storage
        .reserve(Reserve {
            packs: 1,
            ordinals: 0,
        })
        .unwrap();

    let pack_bytes = Arc::new(dummy_pack_bytes());
    let pub_pack = PublishedPack::seal(resv.first_pack_id, PackDomain::Metadata, pack_bytes);

    // Build 1,150 objects (> 1024 DO row limit) including delta chains.
    let mut objects = Vec::with_capacity(1150);
    let mut prev_id: Option<ObjectId> = None;
    for i in 0..1150u32 {
        let oid = ObjectId::for_bytes(&format!("obj-{i}").into_bytes());
        objects.push(ObjectLocation {
            object_id: oid,
            role: ObjectRole::InodeLeaf,
            canonical_length: 64,
            pack_id: resv.first_pack_id,
            group_number: 0,
            record_number: i as usize,
            base: if i % 10 == 0 { None } else { prev_id },
        });
        prev_id = Some(oid);
    }

    let large_pub = Publication {
        packs: vec![pub_pack],
        objects: objects.clone(),
        inode_values: Vec::new(),
        signatures: Vec::new(),
        release_ordinals: None,
    };

    // 1. Direct publish splits into >= 2 waves each <= 1024 rows.
    let pub_before = srv.state.lock().unwrap().publish_calls;
    let out = handles.storage.publish(&large_pub).unwrap();
    assert!(out.lost.is_empty());
    let pub_after = srv.state.lock().unwrap().publish_calls;
    assert!(pub_after - pub_before >= 2);

    let mut locs = Vec::new();
    handles
        .storage
        .locate(&[objects[0].object_id, objects[1149].object_id], &mut locs)
        .unwrap();
    assert_eq!(locs.len(), 2);

    // 2. Fused commit with >1024-row tail returns Fused::Overflow cleanly without hitting DO.
    let scope = ObjectId::for_bytes(b"wave-scope");
    let profile = ObjectId::for_bytes(b"wave-profile");
    let init_root = ObjectId::for_bytes(b"wave-init-root");
    let stack_id = LayerStackId::from_bytes([0x31; 17]).unwrap();
    let stack = handles
        .history
        .initialize_layerstack(&StackInitialization {
            stack: stack_id,
            name: HistoryName::new("waveproj").unwrap(),
            scope,
            profile,
            genesis_root: init_root,
            logical: 0,
        })
        .unwrap();
    let br_name = HistoryName::new("main").unwrap();
    let br_id = BranchId::named(stack_id, &br_name);
    let main_snap = handles
        .history
        .fork(&ForkRequest {
            stack: stack_id,
            branch: br_id,
            name: br_name,
            source: ForkSource::Layer(stack.head_layer),
        })
        .unwrap();
    let do_before = srv.state.lock().unwrap().do_requests;
    let committer = handles.history.committer();
    let req = CommitRequest {
        branch: main_snap.branch.id,
        expected_head: None,
        expected_base: main_snap.branch.base_layer,
        expected_root: init_root,
        candidate_root: ObjectId::for_bytes(b"wave-cand-root"),
        profile,
        scope,
        second_parent: None,
        required_head: None,
        force: false,
        meta: CommitMeta {
            branch: Some(main_snap.branch.id),
            via: CommitVia::Workspace,
            message: None,
            merged_from: None,
            time_ms: 2000,
            statistics: CommitStatistics::default(),
            lww: Vec::new(),
            lww_truncated: false,
            units: Vec::new(),
            displaced: None,
            attempt: Some(CommitAttempt::from_slice(&[3u8; 16]).unwrap()),
            caller: None,
        },
    };
    let res = committer.commit(Some(&large_pub), stack.id, &req, &[]);
    assert!(matches!(res, Err(layerfs_persistence::Fused::Overflow)));
    assert_eq!(srv.state.lock().unwrap().do_requests, do_before);

    // 3. Fused 404 missing_branch and 409 expected_root_mismatch map accurately.
    srv.state.lock().unwrap().force_next_fused_missing_branch = true;
    let err_missing = committer.commit(None, stack.id, &req, &[]);
    assert!(matches!(
        err_missing,
        Err(layerfs_persistence::Fused::History(HistoryError::Missing(
            Missing::Branch
        )))
    ));

    srv.state.lock().unwrap().force_next_fused_root_mismatch = true;
    let err_root = committer.commit(None, stack.id, &req, &[]);
    assert!(matches!(
        err_root,
        Err(layerfs_persistence::Fused::History(
            HistoryError::Integrity(_)
        ))
    ));

    handles.close();
}

#[test]
fn cloudflare_fork_or_ensure_on_held_stale_session_validates_source_and_returns_fresh_remote_snapshot(
) {
    let srv = MockServers::start();
    let dir_a = TempDir::new("ensure_a");
    let dir_b = TempDir::new("ensure_b");
    let sel_a = make_selection(&srv, dir_a.path());
    let sel_b = make_selection(&srv, dir_b.path());
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"binding-key-ensure".to_vec(),
        cursor_key: [0x66; 32],
    };

    let handles_a = CloudflareHandles::create(&sel_a, StoragePolicy::default(), &cfg).unwrap();
    let scope = ObjectId::for_bytes(b"ensure-scope");
    let profile = ObjectId::for_bytes(b"ensure-profile");
    let init_root = ObjectId::for_bytes(b"ensure-init-root");
    let stack_id = LayerStackId::from_bytes([0x31; 17]).unwrap();
    let stack = handles_a
        .history
        .initialize_layerstack(&StackInitialization {
            stack: stack_id,
            name: HistoryName::new("ensureproj").unwrap(),
            scope,
            profile,
            genesis_root: init_root,
            logical: 0,
        })
        .unwrap();
    let br_name = HistoryName::new("main").unwrap();
    let br_id = BranchId::named(stack_id, &br_name);
    let main_initial = handles_a
        .history
        .fork(&ForkRequest {
            stack: stack_id,
            branch: br_id,
            name: br_name.clone(),
            source: ForkSource::Layer(stack.head_layer),
        })
        .unwrap();

    // Session B opens before Session A commits onto `main`, so B holds a stale local catalog.
    let handles_b =
        CloudflareHandles::open_writable(&sel_b, &cfg.binding_key, cfg.cursor_key).unwrap();

    let next_root = ObjectId::for_bytes(b"ensure-committed-root");
    let commit_out = handles_a
        .history
        .commit_branch(&CommitRequest {
            branch: br_id,
            expected_head: None,
            expected_base: main_initial.branch.base_layer,
            expected_root: init_root,
            candidate_root: next_root,
            profile,
            scope,
            second_parent: None,
            required_head: None,
            force: false,
            meta: CommitMeta {
                branch: Some(br_id),
                via: CommitVia::Workspace,
                message: None,
                merged_from: None,
                time_ms: 3000,
                statistics: CommitStatistics::default(),
                lww: Vec::new(),
                lww_truncated: false,
                units: Vec::new(),
                displaced: None,
                attempt: Some(CommitAttempt::from_slice(&[9u8; 16]).unwrap()),
                caller: None,
            },
        })
        .unwrap();
    let remote_head = match commit_out {
        CommitOutcome::Committed { record, .. } => record.id,
        other => panic!("expected Committed, got {other:?}"),
    };

    // 1. Even with `ensure: true` and `main` cached locally, invalid/missing `source` MUST fail.
    let missing_layer =
        LayerId::derive(stack_id, None, ObjectId::for_bytes(b"missing-layer-source"));
    let err_missing_layer = handles_b
        .history
        .fork_or_ensure(
            &ForkRequest {
                stack: stack_id,
                branch: br_id,
                name: br_name.clone(),
                source: ForkSource::Layer(missing_layer),
            },
            true,
        )
        .unwrap_err();
    assert!(matches!(
        err_missing_layer,
        HistoryError::Missing(Missing::Layer)
    ));

    // 2. Non-ancestor / missing source commit on another branch also fails even with `ensure: true`.
    let orphan_commit = layerfs_history::identity::CommitId::from_bytes([0x12; 33]).unwrap();
    let err_missing_commit = handles_b
        .history
        .fork_or_ensure(
            &ForkRequest {
                stack: stack_id,
                branch: br_id,
                name: br_name.clone(),
                source: ForkSource::Commit {
                    branch: br_id,
                    commit: orphan_commit,
                },
            },
            true,
        )
        .unwrap_err();
    assert!(matches!(
        err_missing_commit,
        HistoryError::Missing(Missing::Commit)
    ));

    // 3. Valid `ensure: true` on held stale Session B returns fresh remote `head_commit` & `effective_root`
    //    AND syncs B's local catalog rather than returning stale `head_commit: None`.
    let ensured = handles_b
        .history
        .fork_or_ensure(
            &ForkRequest {
                stack: stack_id,
                branch: br_id,
                name: br_name.clone(),
                source: ForkSource::Layer(stack.head_layer),
            },
            true,
        )
        .unwrap();
    match ensured {
        ForkOutcome::Existing(snap) => {
            assert_eq!(snap.branch.head_commit, Some(remote_head));
            assert_eq!(snap.effective_root, next_root);
            assert_eq!(snap.head_root, Some(next_root));
        }
        ForkOutcome::Forked(snap) => panic!("expected Existing, got Forked({snap:?})"),
    }
    let b_opened = handles_b.history.branch(br_id).unwrap().unwrap();
    assert_eq!(b_opened.head_commit, Some(remote_head));

    // 4. `ensure: false` on existing branch still refuses with NameTaken.
    let dup = handles_b.history.fork_or_ensure(
        &ForkRequest {
            stack: stack_id,
            branch: br_id,
            name: br_name,
            source: ForkSource::Layer(stack.head_layer),
        },
        false,
    );
    assert!(matches!(dup, Err(HistoryError::NameTaken(_))));

    handles_b.close();
    handles_a.close();
}

#[test]
fn cloudflare_verify_lease_unavailable_preserves_unavailable_status() {
    let srv = MockServers::start();
    let cache = TempDir::new("lease-unavail-cache");
    let sel = make_selection(&srv, cache.path());
    let cfg = HistoryCatalogConfig {
        binding_key: b"cf-lease-binding-key".to_vec(),
        cursor_key: [99u8; 32],
        incarnation: 1,
    };

    let handles = CloudflareHandles::create(&sel, StoragePolicy::default(), &cfg).unwrap();
    assert!(handles.storage.verify_lease().unwrap().unwrap().active);
    drop(srv);
    let _ = handles.storage.verify_lease();
    match handles.storage.verify_lease() {
        Err(layerfs_storage::port::PersistenceError::Refused { status }) => {
            assert!(status.contains("unavailable"), "status={status}");
        }
        other => panic!("expected unavailable Refused, got {other:?}"),
    }
    handles.close();
}
