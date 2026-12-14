//! Reproducible Cloudflare read, PackCache, Range, and background prefetch
//! benchmark harness (Issue #2).
//!
//! Covers four workloads through `layerfs_project::init` + `OpenedStore` +
//! `KernelRead` / `KernelData` against controlled mock DO + R2 HTTP servers:
//! 1. `1k_small_plus_4mib`: 1,000 small 1 KiB files + 1 x 4 MiB file
//! 2. `10k_1kib`: 10,000 x 1 KiB files
//! 3. `sparse_random_read`: 64 deterministic 4 KiB sparse reads across a 4 MiB file
//! 4. `sequential_read`: sequential 4 MiB streaming read in 128 KiB FUSE chunks
//!
//! Run with:
//! `cargo +1.85.1 run --release --locked -p layerfs-daemon --example cloudflare_vfs_read_bench`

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
    CloudflareHandles, CloudflareR2Config, CloudflareReadMetrics, CloudflareReadPolicy,
    CloudflareSelection, StoreSelection,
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
use nix::sys::resource::{getrusage, UsageWho};
use sha2::{Digest, Sha256};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(1);
        let p = std::env::temp_dir().join(format!(
            "layerfs-cf-bench-{}-{}-{label}",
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
    let deadline = Instant::now() + Duration::from_secs(30);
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

fn rusage_snapshot() -> (f64, f64, i64) {
    let ru = getrusage(UsageWho::RUSAGE_SELF).unwrap();
    let user_ms =
        ru.user_time().tv_sec() as f64 * 1000.0 + ru.user_time().tv_usec() as f64 / 1000.0;
    let sys_ms =
        ru.system_time().tv_sec() as f64 * 1000.0 + ru.system_time().tv_usec() as f64 / 1000.0;
    #[cfg(target_os = "macos")]
    let rss_kib = ru.max_rss() / 1024;
    #[cfg(not(target_os = "macos"))]
    let rss_kib = ru.max_rss();
    (user_ms, sys_ms, rss_kib)
}

fn make_selection(
    srv: &MockServers,
    cache_dir: &Path,
    prefetch: usize,
    metrics_enabled: bool,
    coalesce_in_flight: bool,
) -> CloudflareSelection {
    let mut sel = CloudflareSelection::new(
        &srv.worker_url,
        "bench-store",
        "bench-worker-token",
        CloudflareR2Config {
            endpoint: srv.r2_endpoint.clone(),
            bucket: "layerfs-packs".to_owned(),
            prefix: String::new(),
            region: "auto".to_owned(),
            access_key: "bench-ak".to_owned(),
            secret_key: "bench-sk".to_owned(),
            allow_tls: false,
            allow_endpoint_path: true,
        },
        cache_dir,
    );
    sel.prefetch_max_packs = prefetch;
    sel.enable_read_metrics = metrics_enabled;
    sel.read_policy = if coalesce_in_flight {
        CloudflareReadPolicy::Coordinated
    } else {
        CloudflareReadPolicy::Legacy
    };
    sel
}

struct SeededCorpus {
    srv: MockServers,
    cfg: HistoryCatalogConfig,
    branch: BranchId,
    files: Vec<(String, [u8; 32], usize)>,
    big_file_bytes: Option<Vec<u8>>,
    _init_cache: TempDir,
    _src: TempDir,
}

fn seed_corpus(label: &str, small_count: usize, big_bytes: usize) -> SeededCorpus {
    let srv = MockServers::start();
    let src = TempDir::new(&format!("src-{label}"));
    let init_cache = TempDir::new(&format!("init-{label}"));
    let mut files = Vec::with_capacity(small_count + usize::from(big_bytes > 0));

    for i in 0..small_count {
        let name = format!("f-{i:05}.bin");
        let mut data = vec![0u8; 1024];
        let seed = (i as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        for (idx, b) in data.iter_mut().enumerate() {
            *b = ((seed >> ((idx % 8) * 8)) as u8).wrapping_add((idx as u8).wrapping_mul(17));
        }
        let digest: [u8; 32] = Sha256::digest(&data).into();
        std::fs::write(src.path().join(&name), &data).unwrap();
        files.push((name, digest, data.len()));
    }

    let big_file_bytes = if big_bytes > 0 {
        // Pseudo-random incompressible payload so large files exercise >PACK_LIMIT Range GETs.
        let mut big = Vec::with_capacity(big_bytes);
        let mut state = 0x55aa_1337_dead_beefu64;
        for _ in 0..big_bytes {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            big.push((state >> 24) as u8);
        }
        let digest: [u8; 32] = Sha256::digest(&big).into();
        std::fs::write(src.path().join("big.bin"), &big).unwrap();
        files.push(("big.bin".to_owned(), digest, big_bytes));
        Some(big)
    } else {
        None
    };

    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: format!("bench-binding-{label}").into_bytes(),
        cursor_key: [0x33; 32],
    };
    let init_sel = make_selection(&srv, init_cache.path(), 0, false, false);
    let handles = CloudflareHandles::create(&init_sel, StoragePolicy::default(), &cfg).unwrap();
    let storage = Storage::new(handles.storage.clone()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    let initialized = Timing::disabled("init", |timer| {
        init(
            &storage,
            &handles.history,
            InitRequest {
                source: src.path(),
                acquisition: &handles.acquisition,
                stack: LayerStackId::from_authority([0x44; 16]),
                name: HistoryName::new(&format!("stack-{label}")).unwrap(),
                scope_seed: [0x45; 32],
                deadline,
            },
            timer,
        )
    })
    .0
    .unwrap();

    let br_name = HistoryName::new("main").unwrap();
    let branch = BranchId::named(initialized.stack.id, &br_name);
    handles
        .history
        .fork(&ForkRequest {
            stack: initialized.stack.id,
            branch,
            name: br_name,
            source: ForkSource::Layer(initialized.stack.head_layer),
        })
        .unwrap();

    SeededCorpus {
        srv,
        cfg,
        branch,
        files,
        big_file_bytes,
        _init_cache: init_cache,
        _src: src,
    }
}

fn read_file_full(
    services: Arc<dyn RequestServices>,
    mount: layerfs_overlay::KernelMount,
    req_seq: &AtomicU64,
    root: u64,
    name: &str,
    expected_sha: &[u8; 32],
) {
    let seq = req_seq.fetch_add(1, Ordering::Relaxed);
    let looked = wait(KernelRead::prepare(
        services.clone(),
        mount,
        seq,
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

    let seq = req_seq.fetch_add(1, Ordering::Relaxed);
    let attr = wait(KernelRead::prepare(
        services.clone(),
        mount,
        seq,
        serial,
        None,
        KernelReadOperation::Getattr { serial },
    ))
    .unwrap();
    wait(attr.dispose()).unwrap();

    let seq = req_seq.fetch_add(1, Ordering::Relaxed);
    let opened = wait(KernelRead::prepare(
        services.clone(),
        mount,
        seq,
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

    let mut hasher = Sha256::new();
    let mut offset = 0u64;
    while offset < size {
        let seq = req_seq.fetch_add(1, Ordering::Relaxed);
        let len = (size - offset).min(128 * 1024) as u32;
        let reply = wait(KernelData::read(
            services.clone(),
            mount,
            seq,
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
        hasher.update(bytes);
        offset += bytes.len() as u64;
    }
    let got: [u8; 32] = hasher.finalize().into();
    assert_eq!(&got, expected_sha, "SHA-256 mismatch for {name}");

    let _ = wait(services.close_file(mount, serial, fh)).unwrap();
}

#[allow(clippy::too_many_arguments)]
fn read_file_sparse(
    services: Arc<dyn RequestServices>,
    mount: layerfs_overlay::KernelMount,
    req_seq: &AtomicU64,
    root: u64,
    name: &str,
    ref_bytes: &[u8],
    offsets: &[u64],
    chunk_len: u32,
) {
    let seq = req_seq.fetch_add(1, Ordering::Relaxed);
    let looked = wait(KernelRead::prepare(
        services.clone(),
        mount,
        seq,
        root,
        None,
        KernelReadOperation::Lookup {
            parent: root,
            name: PathName::new(name).unwrap(),
        },
    ))
    .unwrap();
    let serial = looked.value().unwrap().stat.serial;
    wait(looked.dispose()).unwrap();

    let seq = req_seq.fetch_add(1, Ordering::Relaxed);
    let opened = wait(KernelRead::prepare(
        services.clone(),
        mount,
        seq,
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

    for &off in offsets {
        let seq = req_seq.fetch_add(1, Ordering::Relaxed);
        let reply = wait(KernelData::read(
            services.clone(),
            mount,
            seq,
            serial,
            Some(fh),
            ReadDataInput::File {
                offset: off,
                length: chunk_len,
            },
        ))
        .unwrap()
        .unwrap();
        let bytes = reply.bytes();
        let end = off as usize + bytes.len();
        assert_eq!(
            bytes,
            &ref_bytes[off as usize..end],
            "sparse mismatch at {off}"
        );
    }

    let _ = wait(services.close_file(mount, serial, fh)).unwrap();
}

fn wait_for_prefetch_idle(opened: &layerfs_daemon::bootstrap::OpenedStore, prefetch_enabled: bool) {
    if !prefetch_enabled {
        return;
    }
    let mut prev = opened.cloudflare_metrics().map(|m| {
        (
            m.bg_prefetch_requests,
            m.bg_prefetch_packs_failed,
            m.bg_prefetch_packs_completed,
        )
    });
    for _ in 0..30 {
        std::thread::sleep(Duration::from_millis(20));
        let cur = opened.cloudflare_metrics().map(|m| {
            (
                m.bg_prefetch_requests,
                m.bg_prefetch_packs_failed,
                m.bg_prefetch_packs_completed,
            )
        });
        if cur == prev && cur.map_or(0, |c| c.0 + c.1) > 0 {
            break;
        }
        prev = cur;
    }
}

struct ArmReport {
    arm: &'static str,
    elapsed_ms: f64,
    cpu_ms: f64,
    peak_rss_kib: i64,
    metrics: CloudflareReadMetrics,
    srv_gets: u64,
    srv_ranges: u64,
    srv_do: u64,
}

fn reset_server_counters(srv: &MockServers, delay: Duration) {
    let mut st = srv.state.lock().unwrap();
    st.r2_gets = 0;
    st.r2_range_gets = 0;
    st.r2_puts = 0;
    st.do_requests = 0;
    st.r2_delay = delay;
}

fn read_server_counters(srv: &MockServers) -> (u64, u64, u64) {
    let st = srv.state.lock().unwrap();
    (
        st.r2_gets as u64,
        st.r2_range_gets as u64,
        st.do_requests as u64,
    )
}

#[derive(Clone, Copy)]
enum WorkloadKind {
    AllFiles,
    SparseRandom4k,
    SequentialBig,
}

#[allow(clippy::too_many_arguments)]
fn run_arm(
    corpus: &SeededCorpus,
    arm: &'static str,
    workload: WorkloadKind,
    prefetch: usize,
    coalesce: bool,
    metrics_enabled: bool,
    second_pass: bool,
    r2_delay: Duration,
) -> ArmReport {
    let cache_dir = TempDir::new(arm);
    let overlay_dir = TempDir::new(&format!("ov-{arm}"));
    reset_server_counters(&corpus.srv, r2_delay);

    let sel = make_selection(
        &corpus.srv,
        cache_dir.path(),
        prefetch,
        metrics_enabled,
        coalesce,
    );
    let opened = open_store_observed(
        StoreSelection::Cloudflare(sel),
        &corpus.cfg.binding_key,
        corpus.cfg.cursor_key,
        4,
        16 * 1024 * 1024,
        Default::default(),
    )
    .unwrap();
    let owner = Owner::start(
        &overlay_dir.path().join("owner"),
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
                branch: corpus.branch,
                workspace: WorkspaceId::from_authority([0x88; 32]).unwrap(),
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
    let req_seq = AtomicU64::new(1);

    let sparse_offsets: Vec<u64> = {
        let mut x = 0x1234_5678_9abc_def0u64;
        let max_off = corpus
            .big_file_bytes
            .as_ref()
            .map_or(4096, |b| b.len() - 4096) as u64;
        (0..64)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x % (max_off / 4096).max(1)) * 4096
            })
            .collect()
    };

    let run_once = || {
        let svc = mount_request(&bound, &Fence::default()).unwrap();
        match workload {
            WorkloadKind::AllFiles => {
                for (name, sha, _) in &corpus.files {
                    read_file_full(svc.clone(), mount, &req_seq, root, name, sha);
                }
            }
            WorkloadKind::SparseRandom4k => {
                let big = corpus.big_file_bytes.as_ref().unwrap();
                read_file_sparse(
                    svc,
                    mount,
                    &req_seq,
                    root,
                    "big.bin",
                    big,
                    &sparse_offsets,
                    4096,
                );
            }
            WorkloadKind::SequentialBig => {
                let (_, sha, _) = corpus
                    .files
                    .iter()
                    .find(|(n, _, _)| n == "big.bin")
                    .unwrap();
                read_file_full(svc, mount, &req_seq, root, "big.bin", sha);
            }
        }
    };

    if second_pass {
        run_once();
        wait_for_prefetch_idle(&opened, prefetch > 0);
        opened.reset_cloudflare_metrics();
        reset_server_counters(&corpus.srv, r2_delay);
    }

    let (u0, s0, _) = rusage_snapshot();
    let t0 = Instant::now();
    run_once();
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let (u1, s1, rss_kib) = rusage_snapshot();

    wait_for_prefetch_idle(&opened, prefetch > 0 && !second_pass);
    let metrics = opened.cloudflare_metrics().unwrap();
    let (srv_gets, srv_ranges, srv_do) = read_server_counters(&corpus.srv);

    if metrics_enabled {
        assert_eq!(
            metrics.total_r2_get_requests(),
            srv_gets,
            "{arm}: client total GETs must reconcile with mock R2 GETs"
        );
        assert_eq!(
            metrics.fg_range_requests, srv_ranges,
            "{arm}: client Range GETs must reconcile with mock R2 Range GETs"
        );
        assert_eq!(metrics.s3.get_requests, srv_gets);
        assert_eq!(metrics.s3.range_requests, srv_ranges);
        assert_eq!(metrics.do_requests, srv_do);
    }

    ArmReport {
        arm,
        elapsed_ms,
        cpu_ms: (u1 - u0) + (s1 - s0),
        peak_rss_kib: rss_kib,
        metrics,
        srv_gets,
        srv_ranges,
        srv_do,
    }
}

fn print_report(label: &str, r: &ArmReport) {
    let m = &r.metrics;
    println!(
        "{label:<22} | {arm:<24} | wall={wall:>7.2}ms cpu={cpu:>6.2}ms rss={rss:>7}KiB | \
fg_w={fgw:>3} ({fgwb:>7}B) fg_r={fgr:>3} ({fgrb:>7}B) promo={pro:>2} | \
pf_req={pfr:>3} pf_used={pfu:>7}B pf_unused={pfun:>7}B | \
cache_h={ch:>5} cache_m={cm:>3} | dup={dup} wait_h={wh} sf={sf} | \
srv(get={sg},rng={sr},do={sd})",
        arm = r.arm,
        wall = r.elapsed_ms,
        cpu = r.cpu_ms,
        rss = r.peak_rss_kib,
        fgw = m.fg_whole_requests,
        fgwb = m.fg_whole_bytes,
        fgr = m.fg_range_requests,
        fgrb = m.fg_range_bytes,
        pro = m.fg_range_to_whole_promotions,
        pfr = m.bg_prefetch_requests,
        pfu = m.cache.prefetched_used_bytes,
        pfun = m.cache.prefetched_unused_bytes,
        ch = m.cache.whole_hits + m.cache.range_hits + m.cache.handle_hits,
        cm = m.cache.whole_misses + m.cache.range_misses,
        dup = m.duplicate_pack_downloads,
        wh = m.fg_coalesced_hits,
        sf = m.fg_coalesced_waits,
        sg = r.srv_gets,
        sr = r.srv_ranges,
        sd = r.srv_do,
    );
}

fn percentile(sorted: &[f64], num: usize, den: usize) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) * num) / den;
    sorted[idx]
}

fn run_overhead_study(corpus: &SeededCorpus) {
    println!("\n=== Metrics Collection Overhead Study (1k_small_plus_4mib, N=20 interleaved samples after 2 warmup runs) ===");
    let run_one = |enabled: bool, tag: &str| -> (f64, f64, i64) {
        let cache_dir = TempDir::new(&format!("ovh-{tag}"));
        let overlay_dir = TempDir::new(&format!("ovh-ov-{tag}"));
        let sel = make_selection(&corpus.srv, cache_dir.path(), 0, enabled, false);
        let opened = open_store_observed(
            StoreSelection::Cloudflare(sel),
            &corpus.cfg.binding_key,
            corpus.cfg.cursor_key,
            2,
            16 * 1024 * 1024,
            Default::default(),
        )
        .unwrap();
        let owner = Owner::start(
            &overlay_dir.path().join("owner"),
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
                    branch: corpus.branch,
                    workspace: WorkspaceId::from_authority([0x99; 32]).unwrap(),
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
        let seq = AtomicU64::new(1);
        let svc = mount_request(&bound, &Fence::default()).unwrap();

        let (u0, s0, _) = rusage_snapshot();
        let t0 = Instant::now();
        for (name, sha, _) in &corpus.files {
            read_file_full(svc.clone(), mount, &seq, root, name, sha);
        }
        let wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let (u1, s1, rss_kib) = rusage_snapshot();
        (wall_ms, (u1 - u0) + (s1 - s0), rss_kib)
    };

    for w in 0..2 {
        let _ = run_one(false, &format!("warm-off-{w}"));
        let _ = run_one(true, &format!("warm-on-{w}"));
    }

    let mut off_ms = Vec::with_capacity(20);
    let mut on_ms = Vec::with_capacity(20);
    let mut off_cpu = 0.0f64;
    let mut on_cpu = 0.0f64;
    let mut off_rss = 0i64;
    let mut on_rss = 0i64;

    for i in 0..20 {
        let (w_off, c_off, r_off) = run_one(false, &format!("off-{i}"));
        off_ms.push(w_off);
        off_cpu += c_off;
        off_rss = off_rss.max(r_off);

        let (w_on, c_on, r_on) = run_one(true, &format!("on-{i}"));
        on_ms.push(w_on);
        on_cpu += c_on;
        on_rss = on_rss.max(r_on);
    }
    off_ms.sort_by(|a, b| a.total_cmp(b));
    on_ms.sort_by(|a, b| a.total_cmp(b));
    let p50_off = percentile(&off_ms, 50, 100);
    let p50_on = percentile(&on_ms, 50, 100);
    let p95_off = percentile(&off_ms, 95, 100);
    let p95_on = percentile(&on_ms, 95, 100);
    println!(
        "metrics_enabled=false | N=20 | P50={p50_off:.2}ms | P95={p95_off:.2}ms | cpu_sum={off_cpu:.2}ms | peak_rss={off_rss}KiB"
    );
    println!(
        "metrics_enabled=true  | N=20 | P50={p50_on:.2}ms | P95={p95_on:.2}ms | cpu_sum={on_cpu:.2}ms | peak_rss={on_rss}KiB"
    );
    println!(
        "overhead_delta        | N=20 | dP50={:+.2}ms ({:+.2}%) | dP95={:+.2}ms ({:+.2}%) | dCPU={:+.2}ms ({:+.2}%)",
        p50_on - p50_off,
        (p50_on - p50_off) * 100.0 / p50_off.max(0.001),
        p95_on - p95_off,
        (p95_on - p95_off) * 100.0 / p95_off.max(0.001),
        on_cpu - off_cpu,
        (on_cpu - off_cpu) * 100.0 / off_cpu.max(0.001),
    );
}

fn run_concurrent_latency_study(corpus: &SeededCorpus) {
    println!(
        "\n=== Concurrent Reader + Background Prefetch Study (r2_delay=5ms, 4 reader threads) ==="
    );
    for coalesce in [false, true] {
        let cache_dir = TempDir::new(&format!("conc-{coalesce}"));
        let overlay_dir = TempDir::new(&format!("conc-ov-{coalesce}"));
        reset_server_counters(&corpus.srv, Duration::from_millis(5));
        let sel = make_selection(&corpus.srv, cache_dir.path(), 64, true, coalesce);
        let opened = open_store_observed(
            StoreSelection::Cloudflare(sel),
            &corpus.cfg.binding_key,
            corpus.cfg.cursor_key,
            4,
            16 * 1024 * 1024,
            Default::default(),
        )
        .unwrap();
        let owner = Owner::start(
            &overlay_dir.path().join("owner"),
            ProfileConfig::default(),
            OwnerConfig::default(),
        )
        .unwrap();
        let client = owner.client();
        let bound = Arc::new(
            opened
                .store
                .bind(
                    client.clone(),
                    BindRequest {
                        branch: corpus.branch,
                        workspace: WorkspaceId::from_authority([0xaa; 32]).unwrap(),
                    },
                )
                .unwrap()
                .workspace,
        );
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
        let req_seq = Arc::new(AtomicU64::new(1));
        let files = Arc::new(corpus.files.clone());

        let t0 = Instant::now();
        std::thread::scope(|s| {
            for _ in 0..4 {
                let bound = Arc::clone(&bound);
                let req_seq = Arc::clone(&req_seq);
                let files = Arc::clone(&files);
                s.spawn(move || {
                    let svc = mount_request(&bound, &Fence::default()).unwrap();
                    for (name, sha, _) in files.iter().take(250) {
                        read_file_full(svc.clone(), mount, &req_seq, root, name, sha);
                    }
                    if let Some((name, sha, _)) = files.last() {
                        read_file_full(svc, mount, &req_seq, root, name, sha);
                    }
                });
            }
        });
        let wall_ms = t0.elapsed().as_secs_f64() * 1000.0;
        wait_for_prefetch_idle(&opened, true);
        let m = opened.cloudflare_metrics().unwrap();
        let (sg, sr, sd) = read_server_counters(&corpus.srv);
        assert_eq!(m.total_r2_get_requests(), sg);
        assert_eq!(m.fg_range_requests, sr);
        println!(
            "coalesce={coalesce:<5} | wall={wall_ms:>7.2}ms | fg_whole={:>3} pf_req={:>3} srv_get={sg:>3} | \
dup_dl={} (fg_fg={}, fg_pf={}) | pf_wait={} (hits={}) | sf_coalesced={} | srv_do={sd}",
            m.fg_whole_requests,
            m.bg_prefetch_requests,
            m.duplicate_pack_downloads,
            m.concurrent_dup_fg_fg,
            m.concurrent_dup_fg_prefetch,
            m.fg_coalesced_waits,
            m.fg_coalesced_hits,
            m.fg_coalesced_fallbacks,
        );
    }
}

fn main() {
    println!("Seeding 1k_small_plus_4mib corpus...");
    let c_1k_4m = seed_corpus("1k4m", 1000, 4 * 1024 * 1024);
    println!("Seeding 10k_1kib corpus...");
    let c_10k = seed_corpus("10k1k", 10_000, 0);

    println!("\n=== Workload Matrix ===");
    for (label, corpus, kind) in [
        ("1k_small_plus_4mib", &c_1k_4m, WorkloadKind::AllFiles),
        ("sparse_random_read", &c_1k_4m, WorkloadKind::SparseRandom4k),
        ("sequential_read", &c_1k_4m, WorkloadKind::SequentialBig),
        ("10k_1kib", &c_10k, WorkloadKind::AllFiles),
    ] {
        let r1 = run_arm(
            corpus,
            "cold_prefetch_off",
            kind,
            0,
            false,
            true,
            false,
            Duration::ZERO,
        );
        let r2 = run_arm(
            corpus,
            "second_read_prefetch_off",
            kind,
            0,
            false,
            true,
            true,
            Duration::ZERO,
        );
        let r3 = run_arm(
            corpus,
            "cold_prefetch_on",
            kind,
            64,
            false,
            true,
            false,
            Duration::ZERO,
        );
        let r4 = run_arm(
            corpus,
            "cold_prefetch_on_coalesce",
            kind,
            64,
            true,
            true,
            false,
            Duration::ZERO,
        );
        for r in [r1, r2, r3, r4] {
            print_report(label, &r);
        }
    }

    run_concurrent_latency_study(&c_1k_4m);
    run_overhead_study(&c_1k_4m);
}
