//! Automated end-to-end tests for the `cloudflare` Store backend against a
//! live or local `wrangler dev` Worker + Miniflare/R2 S3 endpoint.
//!
//! Configured via environment variables:
//! - `LAYERFS_TEST_CF_WORKER_URL`
//! - `LAYERFS_TEST_CF_TOKEN`
//! - `LAYERFS_TEST_CF_R2_ENDPOINT`
//! - `LAYERFS_TEST_CF_R2_BUCKET`
//! - `LAYERFS_TEST_CF_R2_ACCESS_KEY`
//! - `LAYERFS_TEST_CF_R2_SECRET_KEY`
//!
//! Optional:
//! - `LAYERFS_TEST_CF_R2_REGION` (default `"auto"`)
//! - `LAYERFS_TEST_CF_R2_PREFIX` (default `""`)
//! - `LAYERFS_TEST_CF_ALLOW_TLS` (`"1"`/`"true"`, defaults to `true` when URL uses `https://`)
//!
//! When required variables are unset, every test prints `NOT_RUN` and passes.

use layerfs_content::{ObjectId, ObjectRole};
use layerfs_history::identity::{BranchId, CommitAttempt, HistoryName, LayerStackId, NodeId};
use layerfs_history::records::{
    BindingHint, CommitMeta, CommitOutcome, CommitRequest, CommitVia, ForkRequest, ForkSource,
    GcIntent, GcIntentKind, GcScopeKind, ReserveRequest, StackInitialization,
};
use layerfs_history::{
    CommitStatistics, FileDigest, HistoryCatalog, HistoryCatalogConfig, InitStatistics,
};
use layerfs_persistence::{
    CloudflareHandles, CloudflareR2Config, CloudflareSelection, Fused, Handles, StoreSelection,
};
use layerfs_storage::location::{
    InodeValueRow, LocatedChains, ObjectLocation, PackDomain, PackInfo, SignatureRow,
};
use layerfs_storage::port::{
    AcquiredPackRead, GroupRead, GroupReadAnswer, PackPersistence, PackRange, PackReadChoice,
    PackReadPlan, PersistenceError, Publication, PublishedPack, Reserve,
};
use layerfs_storage::StoragePolicy;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(1);
        let dir = std::env::temp_dir().join(format!(
            "layerfs-cf-live-e2e-{}-{}-{label}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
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

#[derive(Clone)]
struct LiveEnv {
    worker_url: String,
    token: String,
    r2_endpoint: String,
    r2_bucket: String,
    r2_access_key: String,
    r2_secret_key: String,
    r2_region: String,
    r2_prefix_base: String,
    allow_tls: bool,
}

impl LiveEnv {
    fn from_env() -> Option<Self> {
        let req = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let worker_url = req("LAYERFS_TEST_CF_WORKER_URL")?;
        let token = req("LAYERFS_TEST_CF_TOKEN")?;
        let r2_endpoint = req("LAYERFS_TEST_CF_R2_ENDPOINT")?;
        let r2_bucket = req("LAYERFS_TEST_CF_R2_BUCKET")?;
        let r2_access_key = req("LAYERFS_TEST_CF_R2_ACCESS_KEY")?;
        let r2_secret_key = req("LAYERFS_TEST_CF_R2_SECRET_KEY")?;
        let r2_region = req("LAYERFS_TEST_CF_R2_REGION").unwrap_or_else(|| "auto".to_owned());
        let r2_prefix_base = req("LAYERFS_TEST_CF_R2_PREFIX").unwrap_or_default();
        let allow_tls = req("LAYERFS_TEST_CF_ALLOW_TLS")
            .map(|v| matches!(v.as_str(), "1" | "true" | "TRUE" | "yes"))
            .unwrap_or_else(|| {
                worker_url.starts_with("https://") || r2_endpoint.starts_with("https://")
            });
        Some(Self {
            worker_url,
            token,
            r2_endpoint,
            r2_bucket,
            r2_access_key,
            r2_secret_key,
            r2_region,
            r2_prefix_base,
            allow_tls,
        })
    }

    fn unique_store(&self, label: &str) -> (String, String) {
        static SEQ: AtomicUsize = AtomicUsize::new(1);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let store_key = format!("e2e-{}-{nanos}-{n}-{label}", std::process::id());
        let base = self.r2_prefix_base.trim_matches('/');
        let prefix = if base.is_empty() {
            format!("e2e/{store_key}/")
        } else {
            format!("{base}/e2e/{store_key}/")
        };
        (store_key, prefix)
    }

    fn selection(&self, store_key: &str, prefix: &str, cache_dir: &Path) -> CloudflareSelection {
        let mut sel = CloudflareSelection::new(
            &self.worker_url,
            store_key,
            &self.token,
            CloudflareR2Config {
                endpoint: self.r2_endpoint.clone(),
                bucket: self.r2_bucket.clone(),
                prefix: prefix.to_owned(),
                region: self.r2_region.clone(),
                access_key: self.r2_access_key.clone(),
                secret_key: self.r2_secret_key.clone(),
                allow_tls: self.allow_tls,
                allow_endpoint_path: true,
            },
            cache_dir,
        );
        sel.prefetch_max_packs = 16;
        sel
    }
}

fn require_live_env(test_name: &str) -> Option<LiveEnv> {
    let env = LiveEnv::from_env();
    if env.is_none() {
        eprintln!(
            "NOT_RUN[{test_name}]: LAYERFS_TEST_CF_WORKER_URL (and/or R2/token vars) is unset"
        );
    }
    env
}

fn valid_pack_bytes(domain: PackDomain, seed: u8, total_len: usize) -> Vec<u8> {
    assert!(total_len >= 64);
    let version: u32 = match domain {
        PackDomain::Metadata => 9, // VERSION_ORDINARY
        PackDomain::Payload => 10, // VERSION_CHUNK
    };
    let mut buf = vec![seed; total_len];
    let len_bytes = (total_len as u32).to_le_bytes();
    buf[0..8].copy_from_slice(b"LFPACK\0\0");
    buf[8..12].copy_from_slice(&version.to_le_bytes());
    buf[12..16].copy_from_slice(&1u32.to_le_bytes());
    buf[16..20].copy_from_slice(&len_bytes);
    buf[20..24].copy_from_slice(&0u32.to_le_bytes());
    for (idx, b) in buf[24..].iter_mut().enumerate() {
        *b = seed.wrapping_add((idx % 251) as u8);
    }
    buf
}

fn worker_admin_request(
    env: &LiveEnv,
    store_key: &str,
    method: &str,
    v1_path: &str,
    json_body: Option<&str>,
) -> (u16, String) {
    if env.worker_url.starts_with("http://") {
        let rest = env.worker_url.trim_start_matches("http://");
        let (authority, base_path) = match rest.split_once('/') {
            Some((a, p)) => {
                let p = p.trim_end_matches('/');
                (
                    a,
                    if p.is_empty() {
                        String::new()
                    } else {
                        format!("/{p}")
                    },
                )
            }
            None => (rest, String::new()),
        };
        let (host, port) = match authority.rsplit_once(':') {
            Some((h, p)) => (h, p.parse::<u16>().expect("port")),
            None => (authority, 80u16),
        };
        let addr = (host, port)
            .to_socket_addrs()
            .expect("resolve worker")
            .next()
            .expect("worker addr");
        let mut stream =
            TcpStream::connect_timeout(&addr, Duration::from_secs(5)).expect("connect");
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        let target = format!("{base_path}/stores/{store_key}{v1_path}");
        let payload = json_body.unwrap_or("");
        let mut req = format!(
            "{method} {target} HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Bearer {}\r\nX-Layerfs-Store: {store_key}\r\nConnection: close\r\n",
            env.token
        );
        if json_body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
        }
        req.push_str(&format!(
            "Content-Length: {}\r\n\r\n{payload}",
            payload.len()
        ));
        stream.write_all(req.as_bytes()).expect("write request");
        stream.flush().expect("flush");

        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader.read_line(&mut status_line).expect("read status");
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .expect("parse status");
        let mut content_len: Option<usize> = None;
        let mut chunked = false;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).expect("read header");
            if n == 0 || line == "\r\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().ok();
                } else if k.eq_ignore_ascii_case("transfer-encoding")
                    && v.trim().eq_ignore_ascii_case("chunked")
                {
                    chunked = true;
                }
            }
        }
        let body = if chunked {
            let mut out = Vec::new();
            loop {
                let mut sz_line = String::new();
                if reader.read_line(&mut sz_line).unwrap_or(0) == 0 {
                    break;
                }
                let sz = usize::from_str_radix(sz_line.trim(), 16).unwrap_or(0);
                if sz == 0 {
                    break;
                }
                let mut buf = vec![0u8; sz];
                reader.read_exact(&mut buf).expect("chunk body");
                out.extend_from_slice(&buf);
                let mut crlf = [0u8; 2];
                let _ = reader.read_exact(&mut crlf);
            }
            String::from_utf8_lossy(&out).into_owned()
        } else if let Some(len) = content_len {
            let mut buf = vec![0u8; len];
            reader.read_exact(&mut buf).expect("exact body");
            String::from_utf8_lossy(&buf).into_owned()
        } else {
            let mut buf = Vec::new();
            reader.read_to_end(&mut buf).expect("read to end");
            String::from_utf8_lossy(&buf).into_owned()
        };
        return (status, body);
    }

    let base = env.worker_url.trim_end_matches('/');
    let url = format!("{base}/stores/{store_key}{v1_path}");
    let mut cmd = std::process::Command::new("curl");
    cmd.args(["-4", "-sS", "-X", method, "-w", "\n%{http_code}"]);
    cmd.args(["-H", &format!("Authorization: Bearer {}", env.token)]);
    cmd.args(["-H", &format!("X-Layerfs-Store: {store_key}")]);
    if let Some(body) = json_body {
        cmd.args(["-H", "Content-Type: application/json", "--data-raw", body]);
    }
    cmd.arg(&url);
    let out = cmd.output().expect("run curl");
    assert!(out.status.success(), "curl failed: {:?}", out);
    let text = String::from_utf8_lossy(&out.stdout);
    let (body, code) = text.rsplit_once('\n').expect("curl status suffix");
    (code.trim().parse().expect("status code"), body.to_owned())
}

struct WholePlan;

impl PackReadPlan for WholePlan {
    fn select(
        &mut self,
        _info: PackInfo,
        _prefix: &[u8],
    ) -> Result<PackReadChoice, PersistenceError> {
        Ok(PackReadChoice::Whole)
    }
}

#[test]
fn cf_e2e_create_open_discover_publish_and_r2_reads() {
    let Some(env) = require_live_env("cf_e2e_create_open_discover_publish_and_r2_reads") else {
        return;
    };
    let (store_key, prefix) = env.unique_store("pub");
    let dir_a = TempDir::new("machine-a");
    let sel_a = env.selection(&store_key, &prefix, dir_a.path());

    // Uninitialized Store returns PersistenceError::Missing.
    assert_eq!(
        CloudflareHandles::binding(&sel_a),
        Err(PersistenceError::Missing)
    );

    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"live-binding-key-pub-01".to_vec(),
        cursor_key: [0x3c; 32],
    };
    let handles_a =
        CloudflareHandles::create(&sel_a, StoragePolicy::default(), &cfg).expect("create store");

    // Duplicate create is refused (409 exists -> Refused).
    assert!(CloudflareHandles::create(&sel_a, StoragePolicy::default(), &cfg).is_err());

    // Discovery binding matches.
    assert_eq!(
        CloudflareHandles::binding(&sel_a).expect("binding"),
        cfg.binding_key
    );

    // Wrong binding key on open is refused.
    assert!(CloudflareHandles::open_read_only(&sel_a, b"wrong-key", cfg.cursor_key).is_err());

    // Polymorphic StoreSelection::Cloudflare open works.
    let poly = Handles::open_writable(
        &StoreSelection::Cloudflare(sel_a.clone()),
        &cfg.binding_key,
        cfg.cursor_key,
    )
    .expect("poly open");
    assert!(poly.file().is_none());
    poly.close();

    // Multi-wave reserve + publish with delta chain (`oid3` -> `oid1`).
    let res1 = handles_a
        .storage
        .reserve(Reserve {
            packs: 1,
            ordinals: 2,
        })
        .expect("reserve wave 1");
    assert_eq!(res1.first_pack_id, 1);
    assert_eq!(res1.first_ordinal, 1);

    let pack1_bytes = Arc::new(valid_pack_bytes(PackDomain::Metadata, 0x11, 8192));
    let pack1 = PublishedPack::seal(
        res1.first_pack_id,
        PackDomain::Metadata,
        Arc::clone(&pack1_bytes),
    );
    let oid1 = ObjectId::for_bytes(b"cf-e2e-obj-1");
    let oid2 = ObjectId::for_bytes(b"cf-e2e-obj-2");

    let pub1 = handles_a
        .storage
        .publish(&Publication {
            packs: vec![pack1],
            objects: vec![
                ObjectLocation {
                    object_id: oid1,
                    role: ObjectRole::InodeLeaf,
                    canonical_length: 120,
                    pack_id: res1.first_pack_id,
                    group_number: 0,
                    record_number: 0,
                    base: None,
                },
                ObjectLocation {
                    object_id: oid2,
                    role: ObjectRole::DirectoryLeaf,
                    canonical_length: 64,
                    pack_id: res1.first_pack_id,
                    group_number: 0,
                    record_number: 1,
                    base: None,
                },
            ],
            inode_values: vec![InodeValueRow {
                ordinal: res1.first_ordinal,
                value: [0x2a; 73],
            }],
            signatures: vec![SignatureRow {
                slot: 0,
                stamp: 1,
                object_id: oid1,
                signature: [0x9f; 32],
            }],
            release_ordinals: Some((res1.first_ordinal + 1, 1)),
        })
        .expect("publish wave 1");
    assert!(pub1.lost.is_empty());

    // Wave 2: delta child referencing `oid1` as base + WholeFile pack.
    let res2 = handles_a
        .storage
        .reserve(Reserve {
            packs: 1,
            ordinals: 1,
        })
        .expect("reserve wave 2");
    assert_eq!(res2.first_pack_id, 2);
    // Released ordinal 2 was reclaimed!
    assert_eq!(res2.first_ordinal, 2);

    let pack2_bytes = Arc::new(valid_pack_bytes(PackDomain::Payload, 0x44, 16384));
    let pack2 = PublishedPack::seal(
        res2.first_pack_id,
        PackDomain::Payload,
        Arc::clone(&pack2_bytes),
    );
    let oid3 = ObjectId::for_bytes(b"cf-e2e-obj-3-delta");
    let pub2 = handles_a
        .storage
        .publish(&Publication {
            packs: vec![pack2],
            objects: vec![ObjectLocation {
                object_id: oid3,
                role: ObjectRole::WholeFile,
                canonical_length: 256,
                pack_id: res2.first_pack_id,
                group_number: 0,
                record_number: 0,
                base: Some(oid1),
            }],
            inode_values: vec![InodeValueRow {
                ordinal: res2.first_ordinal,
                value: [0x5b; 73],
            }],
            signatures: Vec::new(),
            release_ordinals: None,
        })
        .expect("publish wave 2");
    assert!(pub2.lost.is_empty());

    // Verify local 0-RTT metadata & write-through cache reads on machine A.
    let diag_before = handles_a.diagnostics().expect("diag before").round_trips;
    let mut locs = Vec::new();
    handles_a
        .storage
        .locate(&[oid1, oid2, oid3], &mut locs)
        .expect("locate");
    assert_eq!(locs.len(), 3);

    let mut chain_rows = Vec::new();
    let mut chains = LocatedChains::default();
    handles_a
        .storage
        .locate_chains(&[oid3], &mut chain_rows, &mut chains)
        .expect("locate_chains");
    assert_eq!(chain_rows.len(), 1, "chain_rows holds root oid3");
    assert_eq!(chains.chains.len(), 1, "expected 1 chain for oid3");
    assert_eq!(
        chains.chains[0].members.len(),
        1,
        "oid3 chain should reference base oid1 in pack 1"
    );
    assert_eq!(chains.chains[0].members[0].pack.pack_id, res1.first_pack_id);

    let mut ivals = Vec::new();
    handles_a
        .storage
        .inode_values(&[1, 2], &mut ivals)
        .expect("inode_values");
    assert_eq!(ivals.len(), 2);

    let mut sigs = Vec::new();
    handles_a.storage.signatures(&mut sigs).expect("signatures");
    assert_eq!(sigs.len(), 1);

    let mut packs_a = Vec::new();
    handles_a
        .storage
        .read_packs(&[res1.first_pack_id, res2.first_pack_id], &mut packs_a)
        .expect("read_packs local cache");
    assert_eq!(packs_a[0].body(), pack1_bytes.as_slice());
    assert_eq!(packs_a[1].body(), pack2_bytes.as_slice());
    assert_eq!(
        handles_a.diagnostics().expect("diag after").round_trips,
        diag_before,
        "metadata + cached pack reads must use 0 network RTTs"
    );

    // Machine B with completely wiped cache dir discovers Store (`discover: true`) and reads from R2!
    let dir_b = TempDir::new("machine-b-wiped");
    let sel_b = env.selection(&store_key, &prefix, dir_b.path());
    let handles_b = CloudflareHandles::attach_read_only(&sel_b, cfg.cursor_key)
        .expect("attach_read_only discover");

    let mut locs_b = Vec::new();
    handles_b
        .storage
        .locate(&[oid1, oid2, oid3], &mut locs_b)
        .expect("locate on machine B");
    assert_eq!(locs_b.len(), 3);

    let mut chains_rows_b = Vec::new();
    let mut chains_b = LocatedChains::default();
    handles_b
        .storage
        .locate_chains(&[oid3], &mut chains_rows_b, &mut chains_b)
        .expect("locate_chains on machine B");
    assert_eq!(chains_rows_b.len(), 1);
    assert_eq!(chains_b.chains.len(), 1);
    assert_eq!(chains_b.chains[0].members.len(), 1);
    assert_eq!(
        chains_b.chains[0].members[0].pack.pack_id,
        res1.first_pack_id
    );

    // Force R2 fetch on machine B (whole pack + ranged read_groups + read_scoped_pack).
    let mut packs_b = Vec::new();
    handles_b
        .storage
        .read_packs(&[res1.first_pack_id], &mut packs_b)
        .expect("read pack 1 from R2");
    assert_eq!(packs_b[0].body(), pack1_bytes.as_slice());

    let p2_info = locs_b
        .iter()
        .find(|l| l.location.object_id == oid3)
        .expect("oid3 loc")
        .pack;
    let mut group_ans = Vec::new();
    handles_b
        .storage
        .read_groups(
            &[GroupRead {
                pack: p2_info,
                ranges: vec![
                    PackRange {
                        offset: 32,
                        length: 128,
                    },
                    PackRange {
                        offset: 12000,
                        length: 256,
                    },
                ],
            }],
            &mut group_ans,
        )
        .expect("read_groups from R2");
    match &group_ans[0] {
        GroupReadAnswer::Ranges(slices) => {
            assert_eq!(slices[0].as_slice(), &pack2_bytes[32..160]);
            assert_eq!(slices[1].as_slice(), &pack2_bytes[12000..12256]);
        }
        other => panic!("expected Ranges, got {other:?}"),
    }

    let mut plan = WholePlan;
    let scoped = handles_b
        .storage
        .read_scoped_pack(res2.first_pack_id, &mut plan)
        .expect("read_scoped_pack");
    match scoped {
        AcquiredPackRead::Whole(p) => {
            assert_eq!(p.info().pack_id, res2.first_pack_id);
            assert_eq!(p.body(), pack2_bytes.as_slice());
        }
        other => panic!("expected Whole, got {other:?}"),
    }

    assert!(
        handles_b.diagnostics().expect("diag B").round_trips > 0,
        "machine B should have performed R2 GETs on cold cache"
    );

    handles_b.close();
    handles_a.close();
}

#[test]
fn cf_e2e_fused_commit_history_and_snapshot_rehydration() {
    let Some(env) = require_live_env("cf_e2e_fused_commit_history_and_snapshot_rehydration") else {
        return;
    };
    let (store_key, prefix) = env.unique_store("hist");
    let dir_a = TempDir::new("hist-a");
    let sel_a = env.selection(&store_key, &prefix, dir_a.path());

    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"live-binding-key-hist-02".to_vec(),
        cursor_key: [0x7e; 32],
    };
    let handles_a =
        CloudflareHandles::create(&sel_a, StoragePolicy::default(), &cfg).expect("create store");

    let scope = ObjectId::for_bytes(b"cf-scope-hist");
    let profile = ObjectId::for_bytes(b"cf-profile-hist");
    let gen_root = ObjectId::for_bytes(b"cf-gen-root");
    let stack_name = HistoryName::new("cf-proj-main").unwrap();
    let mut stack_bytes = [0x41; 17];
    stack_bytes[0] = 0x31;
    let stack_id = LayerStackId::from_bytes(stack_bytes).unwrap();

    let stack = handles_a
        .history
        .initialize_layerstack(&StackInitialization {
            stack: stack_id,
            name: stack_name,
            scope,
            profile,
            genesis_root: gen_root,
            logical: 64,
        })
        .expect("initialize_layerstack");

    let br_name = HistoryName::new("main").unwrap();
    let br_id = BranchId::named(stack_id, &br_name);
    let snap = handles_a
        .history
        .fork(&ForkRequest {
            stack: stack_id,
            branch: br_id,
            name: br_name,
            source: ForkSource::Layer(stack.head_layer),
        })
        .expect("fork");
    assert_eq!(snap.branch.id, br_id);

    // Machine D opens before commits & snapshot compaction so its applied_seq lags compacted_seq later.
    let dir_d = TempDir::new("hist-d-lagging");
    let sel_d = env.selection(&store_key, &prefix, dir_d.path());
    let handles_d = CloudflareHandles::open_read_only(&sel_d, &cfg.binding_key, cfg.cursor_key)
        .expect("open_read_only before compaction");

    // Commit 1: 1-RTT fused commit WITH publication tail & binding hints!
    let res1 = handles_a
        .storage
        .reserve(Reserve {
            packs: 1,
            ordinals: 1,
        })
        .expect("reserve for fused tail");
    let pack1_bytes = Arc::new(valid_pack_bytes(PackDomain::Metadata, 0x71, 4128));
    let pack1 = PublishedPack::seal(
        res1.first_pack_id,
        PackDomain::Metadata,
        Arc::clone(&pack1_bytes),
    );
    let root1 = ObjectId::for_bytes(b"cf-root-1");
    let tail = Publication {
        packs: vec![pack1],
        objects: vec![ObjectLocation {
            object_id: root1,
            role: ObjectRole::DirectoryLeaf,
            canonical_length: 128,
            pack_id: res1.first_pack_id,
            group_number: 0,
            record_number: 0,
            base: None,
        }],
        inode_values: vec![InodeValueRow {
            ordinal: res1.first_ordinal,
            value: [0x61; 73],
        }],
        signatures: Vec::new(),
        release_ordinals: None,
    };

    let attempt1 = CommitAttempt::from_slice(&[0xa1; 16]).unwrap();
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
            message: Some("fused commit 1".to_owned()),
            merged_from: None,
            time_ms: 1000,
            statistics: CommitStatistics::default(),
            lww: Vec::new(),
            lww_truncated: false,
            units: Vec::new(),
            displaced: None,
            attempt: Some(attempt1),
            caller: Some("tester".to_owned()),
        },
    };
    let hint = BindingHint {
        child: 2,
        parent: 1,
        name: b"file.txt".to_vec(),
    };
    let committer = handles_a.history.committer();
    let out1 = committer
        .commit(Some(&tail), stack_id, &req1, &[hint])
        .expect("fused commit 1");
    let c1 = match out1 {
        CommitOutcome::Committed { record, .. } => record,
        other => panic!("expected Committed, got {other:?}"),
    };
    assert_eq!(
        handles_a
            .history
            .commit_by_attempt(attempt1)
            .expect("commit_by_attempt")
            .expect("present")
            .id,
        c1.id
    );

    // Duplicate attempt must NOT replay Committed!
    assert!(matches!(
        committer.commit(None, stack_id, &req1, &[]),
        Err(Fused::Race)
    ));

    // Up-to-date commit returns UpToDate!
    let attempt_utd = CommitAttempt::from_slice(&[0xa2; 16]).unwrap();
    let req_utd = CommitRequest {
        expected_head: Some(c1.id),
        expected_root: root1,
        candidate_root: root1,
        required_head: Some(NodeId::Commit(c1.id)),
        meta: CommitMeta {
            attempt: Some(attempt_utd),
            ..req1.meta.clone()
        },
        ..req1.clone()
    };
    assert!(matches!(
        committer.commit(None, stack_id, &req_utd, &[]),
        Err(Fused::Race) | Ok(CommitOutcome::UpToDate { .. })
    ));

    // Stale expected_head triggers Fused::Race; lane-held commit_branch with updated head succeeds.
    let root2 = ObjectId::for_bytes(b"cf-root-2");
    let attempt2 = CommitAttempt::from_slice(&[0xa3; 16]).unwrap();
    let stale_req = CommitRequest {
        expected_head: None,
        expected_root: gen_root,
        candidate_root: root2,
        required_head: Some(NodeId::Layer(stack.head_layer)),
        meta: CommitMeta {
            attempt: Some(attempt2),
            ..req1.meta.clone()
        },
        ..req1.clone()
    };
    assert!(matches!(
        committer.commit(None, stack_id, &stale_req, &[]),
        Err(Fused::Race)
    ));

    let req2 = CommitRequest {
        expected_head: Some(c1.id),
        expected_root: root1,
        candidate_root: root2,
        required_head: Some(NodeId::Commit(c1.id)),
        meta: CommitMeta {
            attempt: Some(attempt2),
            ..req1.meta.clone()
        },
        ..req1.clone()
    };
    let lane = handles_a.history.publish_lane().expect("publish_lane");
    let out2 = handles_a
        .history
        .commit_branch(&req2)
        .expect("commit_branch");
    let c2 = match out2 {
        CommitOutcome::Committed { record, .. } => record,
        other => panic!("expected Committed, got {other:?}"),
    };
    drop(lane);

    // Reserve inodes, record_init, file digests, mount intent register + release.
    let inodes = handles_a
        .history
        .reserve_inodes(&ReserveRequest { scope, count: 10 })
        .expect("reserve_inodes");
    assert_eq!(inodes.start, 1);
    assert_eq!(inodes.count, 10);

    handles_a
        .history
        .record_init(&InitStatistics {
            entries: 4,
            files: 2,
            bytes: 4096,
            canonical: 4096,
            stored: 4096,
            metadata: 512,
            millis: 5,
        })
        .expect("record_init");
    handles_a
        .history
        .record_file_digests(&[FileDigest {
            digest: [0xd4; 32],
            length: 262_144,
            root: *root2.as_bytes(),
        }])
        .expect("record_file_digests");

    let intent = GcIntent {
        op_id: [0x88; 16],
        kind: GcIntentKind::Mount,
        scope_kind: GcScopeKind::Branch,
        scope_id: br_id.as_slice().to_vec(),
        project_id: Some(stack_id.as_slice().to_vec()),
        workspace: Some([0x12; 32]),
        sandbox: Some("sb1".to_owned()),
        machine: Some("m1".to_owned()),
        project: Some("cf-proj-main".to_owned()),
        branch: Some("main".to_owned()),
        owner_runtime: None,
        owner_boot: None,
        phase: None,
        machine_incarnation: None,
        sandbox_generation: None,
        uncertain: false,
    };
    let _ = handles_a
        .history
        .gc_register_mount(&intent, stack_id, NodeId::Commit(c2.id))
        .expect("gc_register_mount");
    handles_a
        .history
        .gc_release(&intent.op_id)
        .expect("gc_release");

    // Generate R2 catalog snapshot + compact change_log on real Worker/DO!
    let (snap_status, snap_body) = worker_admin_request(
        &env,
        &store_key,
        "POST",
        "/v1/snapshot",
        Some(r#"{"compact":true}"#),
    );
    assert_eq!(
        snap_status, 200,
        "POST /v1/snapshot failed: {snap_status} {snap_body}"
    );

    // Commit 3 AFTER snapshot compaction so cold-start exercises BOTH /v1/snapshot AND /v1/sync!
    let root3 = ObjectId::for_bytes(b"cf-root-3");
    let attempt3 = CommitAttempt::from_slice(&[0xa4; 16]).unwrap();
    let req3 = CommitRequest {
        expected_head: Some(c2.id),
        expected_root: root2,
        candidate_root: root3,
        required_head: Some(NodeId::Commit(c2.id)),
        meta: CommitMeta {
            attempt: Some(attempt3),
            ..req1.meta
        },
        ..req1
    };
    let out3 = committer
        .commit(None, stack_id, &req3, &[])
        .expect("commit 3");
    let c3 = match out3 {
        CommitOutcome::Committed { record, .. } => record,
        other => panic!("expected Committed, got {other:?}"),
    };

    // Machine C: completely empty cache dir -> discovers Store -> streams gzip NDJSON /v1/snapshot
    // from Miniflare R2 -> replays /v1/sync -> reads all commits & packs intact!
    let dir_c = TempDir::new("hist-c-rehydrate");
    let sel_c = env.selection(&store_key, &prefix, dir_c.path());
    let handles_c = CloudflareHandles::attach_read_only(&sel_c, cfg.cursor_key)
        .expect("cold rehydrate after snapshot + compaction");

    assert_eq!(
        handles_c
            .history
            .commit_by_attempt(attempt1)
            .expect("c1")
            .expect("c1 present")
            .id,
        c1.id
    );
    assert_eq!(
        handles_c
            .history
            .commit_by_attempt(attempt3)
            .expect("c3")
            .expect("c3 present")
            .id,
        c3.id
    );
    let stats_c = handles_c.history.statistics().expect("stats_c");
    assert!(stats_c.init.is_some());

    let mut packs_c = Vec::new();
    handles_c
        .storage
        .read_packs(&[res1.first_pack_id], &mut packs_c)
        .expect("read pack1 after snapshot rehydrate");
    assert_eq!(packs_c[0].body(), pack1_bytes.as_slice());

    // Machine D lagged behind compacted_seq (`applied_seq < compacted_seq`); calling
    // `sync_catalog()` hits `/v1/sync` returning `reset_required: true` and must
    // automatically rehydrate from `/v1/snapshot` + `/v1/sync`!
    handles_d
        .storage
        .sync_catalog()
        .expect("sync_catalog across compaction");
    assert_eq!(
        handles_d
            .history
            .commit_by_attempt(attempt3)
            .expect("d c3")
            .expect("d c3 present")
            .id,
        c3.id
    );

    handles_d.close();
    handles_c.close();
    handles_a.close();
}

#[test]
fn cf_e2e_lease_release_and_gc_sweep() {
    let Some(env) = require_live_env("cf_e2e_lease_release_and_gc_sweep") else {
        return;
    };
    let (store_key, prefix) = env.unique_store("gc");
    let dir_a = TempDir::new("gc-a");
    let sel_a = env.selection(&store_key, &prefix, dir_a.path());

    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"live-binding-key-gc-03".to_vec(),
        cursor_key: [0x99; 32],
    };
    let handles_a =
        CloudflareHandles::create(&sel_a, StoragePolicy::default(), &cfg).expect("create store");

    let scope = ObjectId::for_bytes(b"cf-scope-gc");
    let profile = ObjectId::for_bytes(b"cf-profile-gc");
    let live_root = ObjectId::for_bytes(b"cf-gc-live-root");
    let mut stack_bytes = [0x52; 17];
    stack_bytes[0] = 0x31;
    let stack_id = LayerStackId::from_bytes(stack_bytes).unwrap();

    // Reserve & publish two packs:
    // - pack 1 holds `live_root` (referenced by initialized LayerStack)
    // - pack 2 holds an unreferenced/dead object
    let res = handles_a
        .storage
        .reserve(Reserve {
            packs: 2,
            ordinals: 0,
        })
        .expect("reserve 2 packs");
    let p1_id = res.first_pack_id;
    let p2_id = res.first_pack_id + 1;

    let p1_bytes = Arc::new(valid_pack_bytes(PackDomain::Metadata, 0xaa, 4128));
    let p2_bytes = Arc::new(valid_pack_bytes(PackDomain::Metadata, 0xbb, 4128));
    let dead_oid = ObjectId::for_bytes(b"cf-gc-dead-obj");

    let pub_res = handles_a
        .storage
        .publish(&Publication {
            packs: vec![
                PublishedPack::seal(p1_id, PackDomain::Metadata, Arc::clone(&p1_bytes)),
                PublishedPack::seal(p2_id, PackDomain::Metadata, Arc::clone(&p2_bytes)),
            ],
            objects: vec![
                ObjectLocation {
                    object_id: live_root,
                    role: ObjectRole::DirectoryLeaf,
                    canonical_length: 64,
                    pack_id: p1_id,
                    group_number: 0,
                    record_number: 0,
                    base: None,
                },
                ObjectLocation {
                    object_id: dead_oid,
                    role: ObjectRole::DirectoryLeaf,
                    canonical_length: 64,
                    pack_id: p2_id,
                    group_number: 0,
                    record_number: 0,
                    base: None,
                },
            ],
            inode_values: Vec::new(),
            signatures: Vec::new(),
            release_ordinals: None,
        })
        .expect("publish 2 packs");
    assert!(pub_res.lost.is_empty());

    handles_a
        .history
        .initialize_layerstack(&StackInitialization {
            stack: stack_id,
            name: HistoryName::new("gc-proj").unwrap(),
            scope,
            profile,
            genesis_root: live_root,
            logical: 1,
        })
        .expect("initialize_layerstack");

    // Close handles_a so mount lease is released before GC sweep.
    handles_a.close();

    // Verify lease was released (`active_leases: 0`) before triggering GC.
    let (st_code, st_body) = worker_admin_request(&env, &store_key, "GET", "/v1/gc/status", None);
    assert_eq!(st_code, 200, "gc/status failed: {st_code} {st_body}");
    assert!(
        st_body.contains("\"active_leases\":0"),
        "expected active_leases:0 after close(), got: {st_body}"
    );

    // Trigger alarm-driven mark+sweep GC with grace_ms: 0.
    let (run_code, run_body) = worker_admin_request(
        &env,
        &store_key,
        "POST",
        "/v1/gc/run",
        Some(&format!(r#"{{"grace_ms":0,"dead_pack_ids":[{p2_id}]}}"#)),
    );
    assert_eq!(run_code, 200, "gc/run failed: {run_code} {run_body}");

    // Poll `/v1/gc/status` until alarm steps finish (`"state":"idle"`).
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut final_status = String::new();
    while Instant::now() < deadline {
        let (code, body) = worker_admin_request(&env, &store_key, "GET", "/v1/gc/status", None);
        assert_eq!(code, 200);
        final_status = body;
        if final_status.contains("\"state\":\"idle\"") {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        final_status.contains("\"state\":\"idle\""),
        "GC alarm did not complete in time: {final_status}"
    );
    assert!(
        final_status.contains("\"swept_packs\":1")
            && final_status.contains("\"deleted_pack_gc\":1"),
        "expected 1 swept dead pack, got: {final_status}"
    );

    // Fresh machine verifies live pack 1 is intact in R2 and swept pack 2 is gone from R2!
    let dir_b = TempDir::new("gc-b");
    let sel_b = env.selection(&store_key, &prefix, dir_b.path());
    let handles_b =
        CloudflareHandles::attach_read_only(&sel_b, cfg.cursor_key).expect("reopen after gc");

    let mut live_packs = Vec::new();
    handles_b
        .storage
        .read_packs(&[p1_id], &mut live_packs)
        .expect("live pack 1 must still exist in R2");
    assert_eq!(live_packs[0].body(), p1_bytes.as_slice());

    let mut dead_packs = Vec::new();
    let dead_err = handles_b
        .storage
        .read_packs(&[p2_id], &mut dead_packs)
        .expect_err("swept pack 2 must be deleted from R2");
    assert_eq!(dead_err, PersistenceError::Missing);

    handles_b.close();
}
