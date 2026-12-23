//! End-to-end verification of `OpenedStore::cloudflare_metrics()`, shared
//! `PackCache` across writer/readers without double-counting, runtime toggle,
//! and HTTP reconciliation through `KernelRead` / `KernelData`.

#[path = "../../layerfs-persistence/tests/cloudflare/mock_server.rs"]
mod mock_server;

use layerfs_content::filesystem::PathName;
use layerfs_daemon::{
    bootstrap::open_store_observed, mount_request, store::BindRequest, Owner, OwnerConfig,
};
use layerfs_history::{
    BranchId, ForkRequest, ForkSource, HistoryCatalog, HistoryCatalogConfig, HistoryName,
    LayerStackId, WorkspaceId,
};
use layerfs_overlay::ProfileConfig;
use layerfs_persistence::{
    CloudflareHandles, CloudflareR2Config, CloudflareSelection, StoreSelection,
};
use layerfs_project::{init, InitRequest};
use layerfs_storage::{Storage, StoragePolicy};
use layerfs_telemetry::timer::Timing;
use layerfs_vfs::{
    ports::mount::{Fence, RequestServices},
    requests::{KernelData, KernelRead, ReadDataInput},
    KernelReadOperation,
};
use mock_server::MockServers;
use sha2::{Digest, Sha256};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(1);
        let p = std::env::temp_dir().join(format!(
            "layerfs-daemon-cf-metrics-{}-{}-{label}",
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

struct Event(mpsc::SyncSender<()>);
impl Wake for Event {
    fn wake(self: Arc<Self>) {
        let _ = self.0.try_send(());
    }
}

fn wait<T>(future: impl Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    let (send, woken) = mpsc::sync_channel(1);
    let waker = Waker::from(Arc::new(Event(send)));
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Poll::Ready(value) = future.as_mut().poll(&mut Context::from_waker(&waker)) {
            return value;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if woken.recv_timeout(remaining).is_err() {
            panic!("async VFS call timed out");
        }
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
        "daemon-metrics-store",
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

fn read_all_via_vfs(
    services: Arc<dyn RequestServices>,
    mount: layerfs_overlay::KernelMount,
    req_seq: &mut u64,
    root: u64,
    name: &str,
) -> Vec<u8> {
    *req_seq += 1;
    let looked = wait(KernelRead::prepare(
        services.clone(),
        mount,
        *req_seq,
        root,
        None,
        KernelReadOperation::Lookup {
            parent: root,
            name: PathName::new(name).unwrap(),
        },
    ))
    .unwrap();
    let entry = looked.value().unwrap();
    let serial = entry.stat.serial;
    let size = entry.stat.logical_len;
    wait(looked.dispose()).unwrap();

    *req_seq += 1;
    let attr = wait(KernelRead::prepare(
        services.clone(),
        mount,
        *req_seq,
        serial,
        None,
        KernelReadOperation::Getattr { serial },
    ))
    .unwrap();
    wait(attr.dispose()).unwrap();

    *req_seq += 1;
    let opened = wait(KernelRead::prepare(
        services.clone(),
        mount,
        *req_seq,
        serial,
        None,
        KernelReadOperation::Open {
            serial,
            writable: false,
        },
    ))
    .unwrap();
    let fh = opened.value().unwrap().file.unwrap().owner_id();
    wait(opened.dispose()).unwrap();

    let mut out = Vec::with_capacity(size as usize);
    let mut offset = 0u64;
    while offset < size {
        *req_seq += 1;
        let len = (size - offset).min(128 * 1024) as u32;
        let reply = wait(KernelData::read(
            services.clone(),
            mount,
            *req_seq,
            serial,
            Some(fh),
            ReadDataInput::File {
                offset,
                length: len,
            },
        ))
        .unwrap()
        .unwrap();
        let bytes = reply.bytes();
        assert!(!bytes.is_empty());
        out.extend_from_slice(bytes);
        offset += bytes.len() as u64;
    }

    *req_seq += 1;
    wait(services.close_file(mount, serial, fh)).unwrap();
    out
}

#[test]
fn opened_store_reconciles_with_mock_r2_and_avoids_double_counting() {
    let srv = MockServers::start();
    let src = TempDir::new("src");
    let init_cache = TempDir::new("init-cache");
    let read_cache = TempDir::new("read-cache");
    let overlay = TempDir::new("overlay");

    let mut expected_hashes = Vec::new();
    for i in 0..8 {
        let name = format!("small-{i}.bin");
        let data = vec![(i as u8).wrapping_mul(31).wrapping_add(5); 512];
        expected_hashes.push((name.clone(), Sha256::digest(&data).to_vec()));
        std::fs::write(src.path().join(&name), &data).unwrap();
    }
    let big: Vec<u8> = (0..(512 * 1024))
        .map(|i| ((i * 7 + i / 257) & 0xff) as u8)
        .collect();
    expected_hashes.push(("big.bin".to_owned(), Sha256::digest(&big).to_vec()));
    std::fs::write(src.path().join("big.bin"), &big).unwrap();

    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"daemon-cf-metrics-test".to_vec(),
        cursor_key: [0x21; 32],
    };
    let init_sel = make_selection(&srv, init_cache.path(), 0, false);
    let handles = CloudflareHandles::create(&init_sel, StoragePolicy::default(), &cfg).unwrap();
    let storage = Storage::new(handles.storage.clone()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let initialized = Timing::disabled("init", |timer| {
        init(
            &storage,
            &handles.history,
            InitRequest {
                source: src.path(),
                acquisition: &handles.acquisition,
                stack: LayerStackId::from_authority([0x55; 16]),
                name: HistoryName::new("cf-metrics-stack").unwrap(),
                scope_seed: [0x66; 32],
                deadline,
            },
            timer,
        )
    })
    .0
    .unwrap();

    let br_name = HistoryName::new("main").unwrap();
    let br_id = BranchId::named(initialized.stack.id, &br_name);
    handles
        .history
        .fork(&ForkRequest {
            stack: initialized.stack.id,
            branch: br_id,
            name: br_name,
            source: ForkSource::Layer(initialized.stack.head_layer),
        })
        .unwrap();
    drop(storage);
    drop(handles);

    // Reset server HTTP counters after Init so we strictly reconcile the cold open + read mount.
    {
        let mut st = srv.state.lock().unwrap();
        st.r2_gets = 0;
        st.r2_range_gets = 0;
        st.r2_puts = 0;
        st.do_requests = 0;
    }

    let read_sel = make_selection(&srv, read_cache.path(), 0, true);
    let opened = open_store_observed(
        StoreSelection::Cloudflare(read_sel),
        &cfg.binding_key,
        cfg.cursor_key,
        2,
        8 * 1024 * 1024,
        Default::default(),
    )
    .unwrap();

    let owner = Owner::start(
        &overlay.path().join("owner"),
        ProfileConfig::default(),
        OwnerConfig::default(),
    )
    .unwrap();
    let client = owner.client();
    let bound = opened
        .store
        .bind(
            client.clone(),
            BindRequest {
                branch: br_id,
                workspace: WorkspaceId::from_authority([0x77; 32]).unwrap(),
            },
        )
        .unwrap()
        .workspace;
    let root = bound
        .operation()
        .unwrap()
        .workspace()
        .base()
        .unwrap()
        .root()
        .root_inode()
        .serial();
    let mount = client.kernel_mount(bound.route(), root).unwrap();

    let mut req_seq = 0u64;
    // Pass 1: cold read + SHA-256 verification.
    for (name, digest) in &expected_hashes {
        let svc = mount_request(&bound, &Fence::default()).unwrap();
        let data = read_all_via_vfs(svc, mount, &mut req_seq, root, name);
        assert_eq!(
            Sha256::digest(&data).as_slice(),
            digest.as_slice(),
            "sha256 {name}"
        );
    }

    let m1 = opened.cloudflare_metrics().unwrap();
    assert!(m1.enabled);
    assert!(m1.fg_whole_requests + m1.fg_range_requests > 0);
    let (srv_gets_1, srv_ranges_1, srv_do_1) = {
        let st = srv.state.lock().unwrap();
        (
            st.r2_gets as u64,
            st.r2_range_gets as u64,
            st.do_requests as u64,
        )
    };
    assert_eq!(m1.total_r2_get_requests(), srv_gets_1);
    assert_eq!(m1.fg_range_requests, srv_ranges_1);
    assert_eq!(m1.s3.get_requests, srv_gets_1);
    assert_eq!(m1.s3.range_requests, srv_ranges_1);
    assert_eq!(m1.do_requests, srv_do_1);
    assert_eq!(
        m1.cache.whole_misses + m1.fg_range_to_whole_promotions,
        m1.fg_whole_requests,
        "shared writer+reader PackCache must not double-count misses"
    );

    // Pass 2: same-mount hot read must issue zero extra R2 HTTP requests (hits in-memory Store cache).
    for (name, digest) in &expected_hashes {
        let svc = mount_request(&bound, &Fence::default()).unwrap();
        let data = read_all_via_vfs(svc, mount, &mut req_seq, root, name);
        assert_eq!(
            Sha256::digest(&data).as_slice(),
            digest.as_slice(),
            "hot sha256 {name}"
        );
    }
    let (srv_gets_2, srv_ranges_2) = {
        let st = srv.state.lock().unwrap();
        (st.r2_gets as u64, st.r2_range_gets as u64)
    };
    assert_eq!(
        srv_gets_2, srv_gets_1,
        "second read must issue zero extra whole GETs"
    );
    assert_eq!(
        srv_ranges_2, srv_ranges_1,
        "second read must issue zero extra range GETs"
    );

    // Pass 3: runtime switch off + reset must keep counters at zero during reads.
    opened.set_cloudflare_metrics_enabled(false);
    opened.reset_cloudflare_metrics();
    let svc = mount_request(&bound, &Fence::default()).unwrap();
    let _ = read_all_via_vfs(svc, mount, &mut req_seq, root, "small-0.bin");
    let m3 = opened.cloudflare_metrics().unwrap();
    assert!(!m3.enabled);
    assert_eq!(m3.cache.whole_hits, 0);
    assert_eq!(m3.fg_whole_requests, 0);
    assert_eq!(m3.s3.requests, 0);
    assert_eq!(m3.do_requests, 0);

    let _ = mount;
    drop(bound);
    drop(opened);
    drop(client);
    drop(owner);

    // Pass 4: fresh Store over the same warm NVMe PackCache directory hits PackCache
    // with zero R2 HTTP requests.
    {
        let mut st = srv.state.lock().unwrap();
        st.r2_gets = 0;
        st.r2_range_gets = 0;
        st.do_requests = 0;
    }
    let warm_overlay = TempDir::new("warm-overlay");
    let warm_sel = make_selection(&srv, read_cache.path(), 0, true);
    let warm_opened = open_store_observed(
        StoreSelection::Cloudflare(warm_sel),
        &cfg.binding_key,
        cfg.cursor_key,
        2,
        8 * 1024 * 1024,
        Default::default(),
    )
    .unwrap();
    let warm_owner = Owner::start(
        &warm_overlay.path().join("owner"),
        ProfileConfig::default(),
        OwnerConfig::default(),
    )
    .unwrap();
    let warm_client = warm_owner.client();
    let warm_bound = warm_opened
        .store
        .bind(
            warm_client.clone(),
            BindRequest {
                branch: br_id,
                workspace: WorkspaceId::from_authority([0x78; 32]).unwrap(),
            },
        )
        .unwrap()
        .workspace;
    let warm_root = warm_bound
        .operation()
        .unwrap()
        .workspace()
        .base()
        .unwrap()
        .root()
        .root_inode()
        .serial();
    let warm_mount = warm_client
        .kernel_mount(warm_bound.route(), warm_root)
        .unwrap();
    let mut warm_seq = 0u64;
    for (name, digest) in &expected_hashes {
        let svc = mount_request(&warm_bound, &Fence::default()).unwrap();
        let data = read_all_via_vfs(svc, warm_mount, &mut warm_seq, warm_root, name);
        assert_eq!(
            Sha256::digest(&data).as_slice(),
            digest.as_slice(),
            "warm sha256 {name}"
        );
    }
    let m4 = warm_opened.cloudflare_metrics().unwrap();
    let (srv_gets_4, srv_ranges_4, srv_do_4) = {
        let st = srv.state.lock().unwrap();
        (
            st.r2_gets as u64,
            st.r2_range_gets as u64,
            st.do_requests as u64,
        )
    };
    assert_eq!(
        m4.fg_whole_requests, 0,
        "warm NVMe PackCache remount must issue zero whole-pack R2 GETs"
    );
    assert_eq!(
        m4.fg_range_requests, 0,
        "warm NVMe PackCache remount must issue zero range R2 GETs"
    );
    assert_eq!(m4.total_r2_get_requests(), srv_gets_4);
    assert_eq!(
        srv_gets_4, 0,
        "warm remount serves all packs from local PackCache"
    );
    assert_eq!(
        srv_ranges_4, 0,
        "warm remount serves all ranges from local PackCache"
    );
    assert!(
        m4.cache.whole_hits + m4.cache.range_hits > 0,
        "warm remount must record PackCache hits"
    );
    assert_eq!(m4.do_requests, srv_do_4);

    let _ = warm_mount;
    let _ = warm_bound.close();
    drop(warm_bound);

    // Retired reader populated `retired_cf` with `enabled = true`; runtime disable without
    // `reset_cloudflare_metrics` must stop exporting Cloudflare telemetry (`enabled = false`),
    // while re-enabling preserves accumulated counters.
    assert!(warm_opened.cloudflare_metrics().unwrap().enabled);
    warm_opened.set_cloudflare_metrics_enabled(false);
    let m_disabled_after_retire = warm_opened.cloudflare_metrics().unwrap();
    assert!(
        !m_disabled_after_retire.enabled,
        "stale retired_cf.enabled must not keep exporting telemetry after runtime disable"
    );
    warm_opened.set_cloudflare_metrics_enabled(true);
    let m_reenabled = warm_opened.cloudflare_metrics().unwrap();
    assert!(m_reenabled.enabled);
    assert!(m_reenabled.cache.whole_hits + m_reenabled.cache.range_hits > 0);

    // Runtime toggle on Service must persist for future Workspace mounts.
    let svc_registry =
        layerfs_daemon::workspace::Service::new(warm_opened.store.clone(), &warm_owner);
    svc_registry.set_read_metrics_enabled(true);
    assert!(svc_registry.read_metrics_enabled());
    svc_registry.set_read_metrics_enabled(false);
    assert!(!svc_registry.read_metrics_enabled());
    drop(svc_registry);

    drop(warm_opened);
    drop(warm_client);
    drop(warm_owner);
    drop(srv);
}

#[test]
fn cloudflare_telemetry_exports_all_bounded_sections_without_secrets() {
    let cache = layerfs_persistence::PackCacheMetricsSnapshot {
        prefetched_used_bytes: 2048,
        prefetched_unused_bytes: 6144,
        ..Default::default()
    };
    let s3 = layerfs_persistence::s3::S3MetricsSnapshot {
        get_requests: 7,
        ..Default::default()
    };
    let snap = layerfs_persistence::CloudflareReadMetrics {
        enabled: true,
        fg_whole_requests: 3,
        fg_whole_bytes: 4096,
        fg_range_requests: 2,
        fg_range_to_whole_promotions: 1,
        bg_prefetch_requests: 4,
        bg_prefetch_bytes: 8192,
        duplicate_pack_downloads: 1,
        fg_coalesced_hits: 1,
        cache,
        s3,
        ..layerfs_persistence::CloudflareReadMetrics::default()
    };

    let val = layerfs_daemon::telemetry::cloudflare(&snap);
    let rendered = format!("{val:?}");
    assert!(!rendered.contains("pack_id"));
    assert!(!rendered.contains("secret"));
    let layerfs_protocol::sdk::SdkValue::Map(entries) = val else {
        panic!("expected SdkValue::Map");
    };
    let keys: Vec<&str> = entries.iter().map(|(k, _)| k.as_str()).collect();
    for expected in [
        "enabled",
        "window_model",
        "async_attribution",
        "fg_whole",
        "fg_range",
        "fg_put",
        "cache",
        "prefetch",
        "concurrency",
        "catalog",
        "do",
        "s3_reconcile",
    ] {
        assert!(keys.contains(&expected), "missing key {expected}");
    }
}

#[test]
fn cloudflare_branch_snapshot_syncs_remote_commit_for_head_and_expected() {
    let srv = MockServers::start();
    let src = TempDir::new("sync-src");
    let init_cache = TempDir::new("sync-init-cache");
    let daemon_cache = TempDir::new("sync-daemon-cache");
    let remote_cache = TempDir::new("sync-remote-cache");
    std::fs::write(src.path().join("hello.txt"), b"v1\n").unwrap();

    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"daemon-cf-sync-test".to_vec(),
        cursor_key: [0x42; 32],
    };
    let init_sel = make_selection(&srv, init_cache.path(), 0, false);
    let init_handles =
        CloudflareHandles::create(&init_sel, StoragePolicy::default(), &cfg).unwrap();
    let init_storage = Storage::new(init_handles.storage.clone()).unwrap();
    let initialized = Timing::disabled("init", |timer| {
        init(
            &init_storage,
            &init_handles.history,
            InitRequest {
                source: src.path(),
                acquisition: &init_handles.acquisition,
                stack: LayerStackId::from_authority([0x88; 16]),
                name: HistoryName::new("cf-sync-stack").unwrap(),
                scope_seed: [0x99; 32],
                deadline: Instant::now() + Duration::from_secs(30),
            },
            timer,
        )
    })
    .0
    .unwrap();
    let br_name = HistoryName::new("work").unwrap();
    let br_id = BranchId::named(initialized.stack.id, &br_name);
    init_handles
        .history
        .fork(&ForkRequest {
            stack: initialized.stack.id,
            branch: br_id,
            name: br_name,
            source: ForkSource::Layer(initialized.stack.head_layer),
        })
        .unwrap();
    let base_layer = initialized.stack.head_layer;
    let base_root = init_handles
        .history
        .layer(base_layer)
        .unwrap()
        .unwrap()
        .root;
    let profile = initialized.stack.profile;
    let scope = initialized.stack.scope;
    drop(init_storage);
    drop(init_handles);

    // Open the daemon's Store before the remote commit exists.
    let daemon_sel = make_selection(&srv, daemon_cache.path(), 0, false);
    let daemon_opened = open_store_observed(
        StoreSelection::Cloudflare(daemon_sel),
        &cfg.binding_key,
        cfg.cursor_key,
        2,
        8 * 1024 * 1024,
        Default::default(),
    )
    .unwrap();
    let initial_snap = daemon_opened
        .store
        .published(|h| h.branch_snapshot(br_id))
        .unwrap()
        .unwrap();
    assert!(initial_snap.branch.head_commit.is_none());

    // A separate remote writer advances the branch on the DO.
    let remote_sel = make_selection(&srv, remote_cache.path(), 0, false);
    let remote =
        CloudflareHandles::open_writable(&remote_sel, &cfg.binding_key, cfg.cursor_key).unwrap();
    let req = layerfs_history::records::CommitRequest {
        branch: br_id,
        expected_head: None,
        expected_base: base_layer,
        expected_root: base_root,
        candidate_root: layerfs_content::ObjectId::for_bytes(b"remote-root-2"),
        profile,
        scope,
        second_parent: None,
        required_head: Some(layerfs_history::NodeId::Layer(base_layer)),
        force: false,
        meta: layerfs_history::records::CommitMeta {
            branch: Some(br_id),
            via: layerfs_history::records::CommitVia::Workspace,
            message: None,
            time_ms: 1000,
            merged_from: None,
            statistics: layerfs_history::CommitStatistics::default(),
            lww: Vec::new(),
            lww_truncated: false,
            units: Vec::new(),
            displaced: None,
            attempt: Some(
                layerfs_history::identity::CommitAttempt::from_slice(&[0x7a; 16]).unwrap(),
            ),
            caller: None,
        },
    };
    let outcome = remote
        .history
        .committer()
        .commit(None, initialized.stack.id, &req, &[])
        .unwrap();
    let remote_cid = match outcome {
        layerfs_history::records::CommitOutcome::Committed { record, .. } => record.id,
        other => panic!("expected Committed, got {other:?}"),
    };
    remote.close();

    // Unsynced local `branch()` read is stale (`None`).
    let stale = daemon_opened
        .store
        .published(|h| h.branch(br_id))
        .unwrap()
        .unwrap();
    assert_eq!(stale.head_commit, None);

    // Synced `branch_snapshot()` (used by `list_changed` and `resolve_expected`)
    // refreshes over the warm DO socket and exposes both the new head and commit.
    let synced = daemon_opened
        .store
        .published(|h| h.branch_snapshot(br_id))
        .unwrap()
        .unwrap();
    assert_eq!(synced.branch.head_commit, Some(remote_cid));
    let stack = daemon_opened
        .store
        .published(|h| h.layer_stack(synced.branch.stack))
        .unwrap()
        .unwrap();
    let remote_hex = layerfs_protocol::sdk::hex(remote_cid.as_slice());
    let resolved =
        layerfs_store_service::history::resolve::commit(&daemon_opened.store, &stack, &remote_hex)
            .unwrap();
    assert_eq!(resolved.text(), remote_hex);

    drop(daemon_opened);
    drop(srv);
}
