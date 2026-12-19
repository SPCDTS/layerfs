//! Regression, fault-injection, concurrency, branch-switching, GC, and full
//! parity tests for compact binary snapshot (`LFSNAP01`) recovery and safe fallback.
use layerfs_content::ObjectId;
use layerfs_history::records::{
    CommitMeta, CommitOutcome, CommitRequest, CommitStatistics, CommitVia,
};
use layerfs_history::{
    BranchId, CatalogId, CommitAttempt, CommitId, HistoryCatalog, HistoryCatalogConfig,
    HistoryName, LayerId, LayerStackId, NodeId,
};
use layerfs_persistence::internals::cloudflare::{catalog_open_report, with_catalog_reader_lease};
use layerfs_persistence::{CloudflareHandles, CloudflareR2Config, CloudflareSelection};
use layerfs_storage::port::{PackPersistence, PersistenceError};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

struct TempDir(std::path::PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(1);
        let p = std::env::temp_dir().join(format!(
            "layerfs-cf-rec-{}-{}-{label}",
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

#[derive(Clone)]
enum BinMode {
    Valid,
    Custom(Vec<u8>),
    DropMidStream,
    DropAfterFooter,
}

impl Default for BinMode {
    fn default() -> Self {
        Self::Valid
    }
}

struct CompactionTransition {
    use_409: bool,
    snap_seq: u64,
    head_seq: u64,
    snapshot_bin: Vec<u8>,
    snapshot_ndjson: Vec<u8>,
    changes: Vec<(u64, String, String)>,
}

struct SnapshotGate {
    entered: std::sync::mpsc::SyncSender<()>,
    resume: std::sync::mpsc::Receiver<()>,
}

#[derive(Default)]
struct ServerState {
    counts: BTreeMap<String, usize>,
    binding_key: Vec<u8>,
    binding_hex: String,
    catalog_id: [u8; 32],
    catalog_id_hex: String,
    r2_prefix: String,
    trace_salt_hex: String,
    head_seq: u64,
    snapshot_seq: u64,
    compacted_seq: u64,
    next_serial: i64,
    snapshot_ndjson: Vec<u8>,
    snapshot_bin: Vec<u8>,
    bin_mode: BinMode,
    corrupt_ndjson: bool,
    drop_next_open: bool,
    open_inline_limit: Option<usize>,
    open_bodies: Vec<String>,
    sync_compacted_once: Option<CompactionTransition>,
    snapshot_gate: Option<SnapshotGate>,
    changes: Vec<(u64, String, String)>,
    stack_id_hex: String,
    genesis_layer_hex: String,
}

impl ServerState {
    fn count(&self, key: &str) -> usize {
        self.counts.get(key).copied().unwrap_or(0)
    }
    fn reset_counts(&mut self) {
        self.counts.clear();
    }
}

struct MockStoreServer {
    port: u16,
    state: Arc<Mutex<ServerState>>,
    stop: Arc<AtomicBool>,
}

impl MockStoreServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let state = Arc::new(Mutex::new(ServerState {
            next_serial: 1,
            trace_salt_hex: "11".repeat(32),
            ..Default::default()
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let st_bg = Arc::clone(&state);
        let stop_bg = Arc::clone(&stop);
        std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let st_conn = Arc::clone(&st_bg);
                        std::thread::spawn(move || {
                            let mut reader = BufReader::new(stream.try_clone().unwrap());
                            while let Some((method, target, body)) = read_req(&mut reader) {
                                let reply = handle_req(&method, &target, &body, &st_conn);
                                match reply {
                                    Reply::Full(bytes) => {
                                        if stream.write_all(&bytes).is_err()
                                            || stream.flush().is_err()
                                        {
                                            break;
                                        }
                                    }
                                    Reply::PartialThenDrop(bytes) => {
                                        let _ = stream.write_all(&bytes);
                                        let _ = stream.flush();
                                        break;
                                    }
                                    Reply::Drop => break,
                                }
                            }
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
        });
        Self { port, state, stop }
    }
}

impl Drop for MockStoreServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

enum Reply {
    Full(Vec<u8>),
    PartialThenDrop(Vec<u8>),
    Drop,
}

fn read_req(reader: &mut BufReader<std::net::TcpStream>) -> Option<(String, String, Vec<u8>)> {
    let mut first = String::new();
    if reader.read_line(&mut first).ok()? == 0 {
        return None;
    }
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();
    let mut len = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).ok()? == 0 {
            return None;
        }
        if line == "\r\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).ok()?;
    Some((method, target, body))
}

fn json_str_field(body: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let start = body.find(&pat)? + pat.len();
    let end = body[start..].find('"')? + start;
    Some(body[start..end].to_owned())
}

fn json_u64_field(body: &str, key: &str) -> Option<u64> {
    let pat = format!("\"{key}\":");
    let start = body.find(&pat)? + pat.len();
    let digits: String = body[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

fn handle_req(method: &str, target: &str, body: &[u8], state: &Arc<Mutex<ServerState>>) -> Reply {
    let v1 = target.find("/v1/").map(|i| &target[i..]).unwrap_or(target);
    let path_only = v1.split('?').next().unwrap_or(v1);
    let body_str = std::str::from_utf8(body).unwrap_or("{}");
    let mut st = state.lock().unwrap();
    *st.counts.entry(format!("{method} {v1}")).or_insert(0) += 1;
    if v1 != path_only {
        *st.counts
            .entry(format!("{method} {path_only}"))
            .or_insert(0) += 1;
    }

    let (status, ct, resp_body): (&str, &str, Vec<u8>) = match (method, path_only) {
        ("POST", "/v1/open") => {
            if st.drop_next_open {
                st.drop_next_open = false;
                return Reply::Drop;
            }
            st.open_bodies.push(body_str.to_owned());
            let since_seq = json_u64_field(body_str, "since_seq");
            let cold_inline = body_str.contains("\"cold_inline_sync\":true");
            let sync_after = if let Some(since) = since_seq {
                Some(since)
            } else if cold_inline && st.head_seq > st.snapshot_seq {
                Some(st.snapshot_seq)
            } else {
                None
            };
            let sync_field = match sync_after {
                Some(since) => {
                    if since < st.compacted_seq {
                        format!(
                            r#","sync":{{"reset_required":true,"min_seq":{},"entries":[],"has_more":false}}"#,
                            st.compacted_seq + 1
                        )
                    } else {
                        let mut matching: Vec<_> =
                            st.changes.iter().filter(|(s, _, _)| *s > since).collect();
                        let has_more = if let Some(limit) = st.open_inline_limit {
                            let more = matching.len() > limit;
                            matching.truncate(limit);
                            more
                        } else {
                            false
                        };
                        let entries_json: Vec<String> = matching
                            .iter()
                            .map(|(seq, kind, payload)| {
                                format!(r#"{{"seq":{seq},"kind":"{kind}","payload":{payload},"created_ms":100}}"#)
                            })
                            .collect();
                        format!(
                            r#","sync":{{"reset_required":false,"min_seq":1,"entries":[{}],"has_more":{has_more}}}"#,
                            entries_json.join(",")
                        )
                    }
                }
                None => String::new(),
            };
            (
                "200 OK",
                "application/json",
                format!(
                    r#"{{"ok":true,"binding_key":"{}","catalog_id":"{}","incarnation":1,"r2_prefix":"{}","schema_version":1,"head_seq":{},"snapshot_seq":{},"compacted_seq":{},"history_meta":{{"catalog_id":"{}","catalog_incarnation":1,"binding_key":"{}","identity_format":3,"schema_version":1,"next_history_serial":{},"schema_source":"cf","schema_definition":"1"}},"store_policy":{{"schema_version":1,"format_profile":1,"small_file_threshold_bytes":131072,"whole_file_delta_max_depth":16,"chunk_delta_max_depth":16,"metadata_delta_max_depth":8,"next_pack_id":1,"next_ordinal":1,"trace_salt":"{}"}}{sync_field}}}"#,
                    st.binding_hex,
                    st.catalog_id_hex,
                    st.r2_prefix,
                    st.head_seq,
                    st.snapshot_seq,
                    st.compacted_seq,
                    st.catalog_id_hex,
                    st.binding_hex,
                    st.next_serial,
                    st.trace_salt_hex,
                )
                .into_bytes(),
            )
        }
        ("GET", "/v1/sync") => {
            if let Some(tr) = st.sync_compacted_once.take() {
                st.snapshot_seq = tr.snap_seq;
                st.compacted_seq = tr.snap_seq;
                st.head_seq = tr.head_seq;
                st.snapshot_bin = tr.snapshot_bin;
                st.snapshot_ndjson = tr.snapshot_ndjson;
                st.changes = tr.changes;
                st.open_inline_limit = None;
                if tr.use_409 {
                    let err_body = br#"{"error":{"code":"compacted","message":"compacted"}}"#;
                    let hdr = format!(
                        "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
                        err_body.len()
                    );
                    let mut out = hdr.into_bytes();
                    out.extend_from_slice(err_body);
                    return Reply::Full(out);
                }
                (
                    "200 OK",
                    "application/json",
                    format!(
                        r#"{{"head_seq":{},"incarnation":1,"snapshot_seq":{},"compacted_seq":{},"reset_required":true,"entries":[],"has_more":false}}"#,
                        st.head_seq, st.snapshot_seq, st.compacted_seq
                    )
                    .into_bytes(),
                )
            } else {
                let after = v1
                    .split("after_seq=")
                    .nth(1)
                    .and_then(|s| s.split('&').next())
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0);
                if after < st.compacted_seq {
                    (
                    "200 OK",
                    "application/json",
                    format!(
                        r#"{{"head_seq":{},"incarnation":1,"snapshot_seq":{},"compacted_seq":{},"reset_required":true,"entries":[],"has_more":false}}"#,
                        st.head_seq, st.snapshot_seq, st.compacted_seq
                    )
                    .into_bytes(),
                )
                } else {
                    let entries: Vec<String> = st
                        .changes
                        .iter()
                        .filter(|(s, _, _)| *s > after)
                        .map(|(s, k, p)| {
                            format!(r#"{{"seq":{s},"kind":"{k}","payload":{p},"created_ms":100}}"#)
                        })
                        .collect();
                    (
                    "200 OK",
                    "application/json",
                    format!(
                        r#"{{"head_seq":{},"incarnation":1,"snapshot_seq":{},"compacted_seq":{},"reset_required":false,"entries":[{}],"has_more":false}}"#,
                        st.head_seq,
                        st.snapshot_seq,
                        st.compacted_seq,
                        entries.join(",")
                    )
                    .into_bytes(),
                )
                }
            }
        }
        ("GET", "/v1/snapshot") => {
            if let Some(gate) = st.snapshot_gate.take() {
                drop(st);
                let _ = gate.entered.send(());
                let _ = gate.resume.recv();
                st = state.lock().unwrap();
            }
            if v1.contains("format=bin") {
                match &st.bin_mode {
                    BinMode::Valid => (
                        "200 OK",
                        "application/vnd.layerfs.snapshot; version=1",
                        st.snapshot_bin.clone(),
                    ),
                    BinMode::Custom(bytes) => (
                        "200 OK",
                        "application/vnd.layerfs.snapshot; version=1",
                        bytes.clone(),
                    ),
                    BinMode::DropMidStream => {
                        let partial = &st.snapshot_bin[..st.snapshot_bin.len().min(32)];
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.layerfs.snapshot; version=1\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            st.snapshot_bin.len()
                        );
                        let mut out = hdr.into_bytes();
                        out.extend_from_slice(partial);
                        return Reply::PartialThenDrop(out);
                    }
                    BinMode::DropAfterFooter => {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/vnd.layerfs.snapshot; version=1\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
                            st.snapshot_bin.len()
                        );
                        let mut out = hdr.into_bytes();
                        out.extend_from_slice(&st.snapshot_bin);
                        out.extend_from_slice(b"\r\n");
                        // Intentionally omit terminating 0\r\n\r\n chunk so post-footer EOF probe hits ConnectionAborted.
                        return Reply::PartialThenDrop(out);
                    }
                }
            } else if st.corrupt_ndjson {
                (
                    "200 OK",
                    "application/x-ndjson",
                    b"{corrupt-ndjson\n".to_vec(),
                )
            } else {
                ("200 OK", "application/x-ndjson", st.snapshot_ndjson.clone())
            }
        }
        ("POST", "/v1/lease/heartbeat") => (
            "200 OK",
            "application/json",
            br#"{"active":true,"expires_ms":9999999999,"head_seq":0,"incarnation":1}"#.to_vec(),
        ),
        ("POST", "/v1/commit/fused") => {
            let branch = json_str_field(body_str, "branch").unwrap();
            let base_hex = json_str_field(body_str, "expected_base").unwrap();
            let root = json_str_field(body_str, "candidate_root").unwrap();
            let attempt = json_str_field(body_str, "attempt").unwrap();
            let parent = json_str_field(body_str, "expected_head");
            let branch_id = BranchId::from_slice(&hex_dec(&branch)).unwrap();
            let base_id = LayerId::from_slice(&hex_dec(&base_hex)).unwrap();
            let parent_id = parent
                .as_deref()
                .map(|h| CommitId::from_slice(&hex_dec(h)).unwrap());
            let root_oid = ObjectId::from_bytes(&hex_dec(&root)).unwrap();
            let attempt_id = CommitAttempt::from_slice(&hex_dec(&attempt)).unwrap();
            let meta = CommitMeta {
                branch: Some(branch_id),
                via: CommitVia::Workspace,
                message: None,
                merged_from: None,
                time_ms: 1000,
                statistics: CommitStatistics::default(),
                lww: Vec::new(),
                lww_truncated: false,
                units: Vec::new(),
                displaced: None,
                attempt: Some(attempt_id),
                caller: None,
            };
            let cid = CommitId::derive(root_oid, parent_id, base_id, None, &meta);
            let cid_hex = hex_enc(cid.as_slice());
            let serial = st.next_serial;
            st.next_serial += 1;
            st.head_seq += 1;
            let seq = st.head_seq;
            let stack = st.stack_id_hex.clone();
            let parent_json = parent
                .map(|p| format!(r#""{p}""#))
                .unwrap_or_else(|| "null".to_owned());
            let payload = format!(
                r#"{{"publication":null,"binding_hint_blocks":[],"commit":{{"commit_id":"{cid_hex}","layer_stack_id":"{stack}","root_id":"{root}","parent_commit_id":{parent_json},"base_layer_id":"{base_hex}","second_parent_id":null,"branch_id":"{branch}","via":1,"message":null,"merged_from_id":null,"created_ms":1000,"logical":0,"new_canonical":0,"new_stored":0,"new_metadata":0,"lww_b64":"","displaced_id":null,"attempt":"{attempt}","history_serial":{serial},"caller":null}},"commit_lineage":{{"commit_id":"{cid_hex}","run":"{cid_hex}","depth":1,"newest":{serial},"merged":null}},"branch_advance":{{"branch_id":"{branch}","head_commit_id":"{cid_hex}"}}}}"#
            );
            st.changes
                .push((seq, "commit_fused".to_owned(), payload.clone()));
            (
                "200 OK",
                "application/json",
                format!(
                    r#"{{"outcome":"committed","commit_id":"{cid_hex}","history_serial":{serial},"displaced_id":null,"created_ms":1000,"head_seq":{seq},"incarnation":1,"change_entries":[{{"seq":{seq},"kind":"commit_fused","payload":{payload},"created_ms":100}}]}}"#
                )
                .into_bytes(),
            )
        }
        _ => (
            "404 Not Found",
            "application/json",
            br#"{"error":{"code":"not_found","message":"unknown"}}"#.to_vec(),
        ),
    };

    let mut hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        resp_body.len()
    )
    .into_bytes();
    hdr.extend_from_slice(&resp_body);
    Reply::Full(hdr)
}

fn hex_enc(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_dec(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

fn tagged_bytes(tag: u8, id: u64, len: usize) -> Vec<u8> {
    let mut b = vec![0u8; len];
    b[0] = tag;
    b[len - 8..].copy_from_slice(&id.to_be_bytes());
    b
}

fn oid_bytes(ns: u64, id: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0..8].copy_from_slice(&ns.to_be_bytes());
    b[8..16].copy_from_slice(&id.to_be_bytes());
    b
}

fn push_uvarint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn push_ivarint(out: &mut Vec<u8>, v: i64) {
    push_uvarint(out, ((v << 1) ^ (v >> 63)) as u64);
}

fn push_bytes(out: &mut Vec<u8>, b: &[u8]) {
    push_uvarint(out, b.len() as u64);
    out.extend_from_slice(b);
}

fn push_opt_bytes(out: &mut Vec<u8>, b: Option<&[u8]>) {
    match b {
        None => out.push(0),
        Some(v) => {
            push_uvarint(out, v.len() as u64 + 1);
            out.extend_from_slice(v);
        }
    }
}

fn push_str(out: &mut Vec<u8>, s: &str) {
    push_bytes(out, s.as_bytes());
}

fn push_opt_str(out: &mut Vec<u8>, s: Option<&str>) {
    push_opt_bytes(out, s.map(str::as_bytes));
}

fn push_batch(out: &mut Vec<u8>, table_id: u8, rows: u32, payload: &[u8]) {
    out.push(0x02);
    out.push(table_id);
    out.extend_from_slice(&rows.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);
}

struct Fixture {
    cfg: HistoryCatalogConfig,
    stack_id: LayerStackId,
    base_layer_id: LayerId,
    main_branch_id: BranchId,
    dev_branch_id: BranchId,
    main_head_commit: CommitId,
    dev_head_commit: CommitId,
    object_ids: Vec<ObjectId>,
    snapshot_ndjson: Vec<u8>,
    snapshot_bin: Vec<u8>,
    post_snapshot_change: (u64, String, String),
    post_commit_id: CommitId,
    post_commit_root: ObjectId,
}

fn build_fixture(snapshot_seq: u64) -> Fixture {
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"recovery-parity-binding-key".to_vec(),
        cursor_key: [0x22; 32],
    };
    let cid_bytes = CatalogId::derive(&cfg.binding_key).unwrap().to_bytes();
    let cid_hex = hex_enc(&cid_bytes);
    let binding_hex = hex_enc(&cfg.binding_key);
    let trace_salt = [0x11u8; 32];
    let trace_salt_hex = hex_enc(&trace_salt);

    let stack_b = tagged_bytes(0x31, 1, 17);
    let stack_id = LayerStackId::from_slice(&stack_b).unwrap();
    let gen_root_b = oid_bytes(2, 0);
    let gen_root = ObjectId::from_bytes(&gen_root_b).unwrap();
    let gen_layer_id = LayerId::derive(stack_id, None, gen_root);
    let gen_layer_b = gen_layer_id.as_slice().to_vec();
    let scope_b = oid_bytes(3, 1);
    let prof_b = oid_bytes(4, 1);

    let main_br_name = HistoryName::new("main").unwrap();
    let main_branch_id = BranchId::named(stack_id, &main_br_name);
    let dev_br_name = HistoryName::new("dev").unwrap();
    let dev_branch_id = BranchId::named(stack_id, &dev_br_name);
    let retired_br_id = BranchId::named(stack_id, &HistoryName::new("old-br").unwrap());

    let main_head_root = ObjectId::from_bytes(&oid_bytes(5, 1)).unwrap();
    let main_meta = CommitMeta {
        branch: Some(main_branch_id),
        via: CommitVia::Workspace,
        message: Some("main commit".to_owned()),
        merged_from: None,
        time_ms: 1000,
        statistics: CommitStatistics::default(),
        lww: Vec::new(),
        lww_truncated: false,
        units: Vec::new(),
        displaced: None,
        attempt: None,
        caller: Some("tester".to_owned()),
    };
    let main_head_commit = CommitId::derive(main_head_root, None, gen_layer_id, None, &main_meta);

    let dev_head_root = ObjectId::from_bytes(&oid_bytes(5, 2)).unwrap();
    let dev_meta = CommitMeta {
        branch: Some(dev_branch_id),
        via: CommitVia::Workspace,
        message: Some("dev commit".to_owned()),
        merged_from: None,
        time_ms: 1001,
        statistics: CommitStatistics::default(),
        lww: Vec::new(),
        lww_truncated: false,
        units: Vec::new(),
        displaced: None,
        attempt: None,
        caller: Some("tester".to_owned()),
    };
    let dev_head_commit = CommitId::derive(dev_head_root, None, gen_layer_id, None, &dev_meta);

    let post_commit_root = ObjectId::from_bytes(&oid_bytes(5, 3)).unwrap();
    let post_meta = CommitMeta {
        branch: Some(main_branch_id),
        via: CommitVia::Workspace,
        message: Some("post-snap".to_owned()),
        merged_from: None,
        time_ms: 1002,
        statistics: CommitStatistics::default(),
        lww: Vec::new(),
        lww_truncated: false,
        units: Vec::new(),
        displaced: None,
        attempt: None,
        caller: None,
    };
    let post_commit_id = CommitId::derive(
        post_commit_root,
        Some(main_head_commit),
        gen_layer_id,
        None,
        &post_meta,
    );

    let mut object_ids = Vec::new();
    for i in 0..32usize {
        object_ids.push(ObjectId::from_bytes(&oid_bytes(10, i as u64)).unwrap());
    }

    // Build binary snapshot
    let mut bin = Vec::new();
    bin.extend_from_slice(b"LFSNAP01");
    bin.push(0x01);
    bin.extend_from_slice(&1u32.to_le_bytes());
    bin.extend_from_slice(&cid_bytes);
    bin.extend_from_slice(&1u64.to_le_bytes());
    bin.extend_from_slice(&snapshot_seq.to_le_bytes());
    push_str(&mut bin, "tenant-1/");
    let mut bh = blake3::Hasher::new();
    bh.update(b"layerfs/snapshot/binding/v1\0");
    bh.update(&cfg.binding_key);
    bin.extend_from_slice(bh.finalize().as_bytes());

    let mut row_count = 0u64;
    let mut buf = Vec::new();

    // 1: store_policy
    for v in [1i64, 1, 131072, 16, 16, 8] {
        push_ivarint(&mut buf, v);
    }
    push_uvarint(&mut buf, 2);
    push_uvarint(&mut buf, 1);
    push_bytes(&mut buf, &trace_salt);
    push_batch(&mut bin, 1, 1, &buf);
    row_count += 1;

    // 2: store_totals
    buf.clear();
    for v in [100u64, 4096, 2048, 512, 32, 30, 4096, 4096, 2048, 512, 15] {
        push_uvarint(&mut buf, v);
    }
    push_batch(&mut bin, 2, 1, &buf);
    row_count += 1;

    // 3: history_meta
    buf.clear();
    push_bytes(&mut buf, &cid_bytes);
    push_uvarint(&mut buf, 1);
    push_bytes(&mut buf, &cfg.binding_key);
    push_uvarint(&mut buf, 3);
    push_uvarint(&mut buf, 1);
    push_ivarint(&mut buf, 4);
    push_str(&mut buf, "cf");
    push_str(&mut buf, "1");
    push_batch(&mut bin, 3, 1, &buf);
    row_count += 1;

    // 4: pack
    buf.clear();
    push_uvarint(&mut buf, 1);
    push_uvarint(&mut buf, 1);
    push_bytes(&mut buf, &[0xab; 32]);
    push_uvarint(&mut buf, 4096);
    push_bytes(&mut buf, &[0u8; 24]);
    push_batch(&mut bin, 4, 1, &buf);
    row_count += 1;

    // 5: object_location
    buf.clear();
    for (i, oid) in object_ids.iter().enumerate() {
        push_bytes(&mut buf, oid.as_bytes());
        push_uvarint(&mut buf, 1);
        push_uvarint(&mut buf, 128 + i as u64);
        push_uvarint(&mut buf, 1);
        push_uvarint(&mut buf, 0);
        push_uvarint(&mut buf, i as u64);
        push_opt_bytes(&mut buf, None);
    }
    push_batch(&mut bin, 5, object_ids.len() as u32, &buf);
    row_count += object_ids.len() as u64;

    // 8: layer_stack
    buf.clear();
    push_bytes(&mut buf, &stack_b);
    push_str(&mut buf, "proj");
    push_bytes(&mut buf, &scope_b);
    push_bytes(&mut buf, &prof_b);
    push_bytes(&mut buf, &gen_layer_b);
    push_batch(&mut bin, 8, 1, &buf);
    row_count += 1;

    // 9: layer
    buf.clear();
    push_bytes(&mut buf, &gen_layer_b);
    push_bytes(&mut buf, &stack_b);
    push_opt_bytes(&mut buf, None);
    push_bytes(&mut buf, &gen_root_b);
    push_opt_bytes(&mut buf, None);
    push_uvarint(&mut buf, 20);
    push_bytes(&mut buf, &[]);
    push_opt_bytes(&mut buf, None);
    push_ivarint(&mut buf, 1);
    push_batch(&mut bin, 9, 1, &buf);
    row_count += 1;

    // 10: commit (main + dev)
    buf.clear();
    for (cid, root_b, br_b, msg, serial, ms) in [
        (
            main_head_commit.as_slice(),
            main_head_root.as_bytes(),
            main_branch_id.as_slice(),
            "main commit",
            2i64,
            1000i64,
        ),
        (
            dev_head_commit.as_slice(),
            dev_head_root.as_bytes(),
            dev_branch_id.as_slice(),
            "dev commit",
            3i64,
            1001i64,
        ),
    ] {
        push_bytes(&mut buf, cid);
        push_bytes(&mut buf, &stack_b);
        push_bytes(&mut buf, root_b);
        push_opt_bytes(&mut buf, None);
        push_bytes(&mut buf, &gen_layer_b);
        push_opt_bytes(&mut buf, None);
        push_opt_bytes(&mut buf, Some(br_b));
        push_uvarint(&mut buf, 1);
        push_opt_str(&mut buf, Some(msg));
        push_opt_bytes(&mut buf, None);
        push_ivarint(&mut buf, ms);
        push_uvarint(&mut buf, 40);
        push_uvarint(&mut buf, 10);
        push_uvarint(&mut buf, 10);
        push_uvarint(&mut buf, 10);
        push_bytes(&mut buf, &[]);
        push_opt_bytes(&mut buf, None);
        push_opt_bytes(&mut buf, None);
        push_ivarint(&mut buf, serial);
        push_opt_str(&mut buf, Some("tester"));
    }
    push_batch(&mut bin, 10, 2, &buf);
    row_count += 2;

    // 11: branch (main, dev, retired)
    buf.clear();
    for (bid, name, head) in [
        (
            main_branch_id.as_slice(),
            "main",
            Some(main_head_commit.as_slice()),
        ),
        (
            dev_branch_id.as_slice(),
            "dev",
            Some(dev_head_commit.as_slice()),
        ),
        (retired_br_id.as_slice(), "old-br", None),
    ] {
        push_bytes(&mut buf, bid);
        push_bytes(&mut buf, &stack_b);
        push_str(&mut buf, name);
        push_bytes(&mut buf, &gen_layer_b);
        push_opt_bytes(&mut buf, None);
        push_opt_bytes(&mut buf, head);
    }
    push_batch(&mut bin, 11, 3, &buf);
    row_count += 3;

    // 14: layer_lineage
    buf.clear();
    push_bytes(&mut buf, &gen_layer_b);
    push_bytes(&mut buf, &stack_b);
    push_uvarint(&mut buf, 0);
    push_uvarint(&mut buf, 0);
    push_batch(&mut bin, 14, 1, &buf);
    row_count += 1;

    // 15: commit_lineage
    buf.clear();
    for (cid, serial) in [
        (main_head_commit.as_slice(), 2u64),
        (dev_head_commit.as_slice(), 3u64),
    ] {
        push_bytes(&mut buf, cid);
        push_bytes(&mut buf, cid);
        push_uvarint(&mut buf, 1);
        push_uvarint(&mut buf, serial);
        push_opt_bytes(&mut buf, None);
    }
    push_batch(&mut bin, 15, 2, &buf);
    row_count += 2;

    // 19: branch_retired
    buf.clear();
    push_bytes(&mut buf, retired_br_id.as_slice());
    push_uvarint(&mut buf, 500);
    push_batch(&mut bin, 19, 1, &buf);
    row_count += 1;

    // 22: project_epoch
    buf.clear();
    push_bytes(&mut buf, &stack_b);
    push_uvarint(&mut buf, 7);
    push_batch(&mut bin, 22, 1, &buf);
    row_count += 1;

    let digest = blake3::hash(&bin);
    bin.push(0x03);
    bin.extend_from_slice(b"LFSEND01");
    bin.extend_from_slice(&snapshot_seq.to_le_bytes());
    bin.extend_from_slice(&row_count.to_le_bytes());
    bin.extend_from_slice(digest.as_bytes());

    // Build matching NDJSON snapshot
    use std::fmt::Write;
    let mut ndj = String::new();
    let _ = writeln!(
        ndj,
        r#"{{"type":"header","schema_version":1,"catalog_id":"{cid_hex}","incarnation":1,"snapshot_seq":{snapshot_seq},"r2_prefix":"tenant-1/"}}"#
    );
    let _ = writeln!(
        ndj,
        r#"{{"type":"row","table":"store_policy","row":{{"schema_version":1,"format_profile":1,"small_file_threshold_bytes":131072,"whole_file_delta_max_depth":16,"chunk_delta_max_depth":16,"metadata_delta_max_depth":8,"next_pack_id":2,"next_ordinal":1,"trace_salt":"{trace_salt_hex}"}}}}"#
    );
    let _ = writeln!(
        ndj,
        r#"{{"type":"row","table":"store_totals","row":{{"logical":100,"canonical":4096,"stored":2048,"metadata":512,"init_entries":32,"init_files":30,"init_bytes":4096,"init_canonical":4096,"init_stored":2048,"init_metadata":512,"init_millis":15}}}}"#
    );
    let _ = writeln!(
        ndj,
        r#"{{"type":"row","table":"history_meta","row":{{"catalog_id":"{cid_hex}","catalog_incarnation":1,"binding_key":"{binding_hex}","identity_format":3,"schema_version":1,"next_history_serial":4,"schema_source":"cf","schema_definition":"1"}}}}"#
    );
    let _ = writeln!(
        ndj,
        r#"{{"type":"row","table":"pack","row":{{"pack_id":1,"domain":1,"digest":"{}","length":4096,"directory_b64":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}}}}"#,
        "ab".repeat(32)
    );
    for (i, oid) in object_ids.iter().enumerate() {
        let _ = writeln!(
            ndj,
            r#"{{"type":"row","table":"object_location","row":{{"object_id":"{}","role":1,"canonical_length":{},"pack_id":1,"group_number":0,"record_number":{i},"ancestors_b64":null}}}}"#,
            hex_enc(oid.as_bytes()),
            128 + i
        );
    }
    let _ = writeln!(
        ndj,
        r#"{{"type":"row","table":"layer_stack","row":{{"layer_stack_id":"{}","name":"proj","scope_id":"{}","profile_id":"{}","head_layer_id":"{}"}}}}"#,
        hex_enc(&stack_b),
        hex_enc(&scope_b),
        hex_enc(&prof_b),
        hex_enc(&gen_layer_b)
    );
    let _ = writeln!(
        ndj,
        r#"{{"type":"row","table":"layer","row":{{"layer_id":"{}","layer_stack_id":"{}","parent_layer_id":null,"root_id":"{}","source_branch_id":null,"logical":20,"overwrote_b64":"","source_commit_id":null,"history_serial":1}}}}"#,
        hex_enc(&gen_layer_b),
        hex_enc(&stack_b),
        hex_enc(&gen_root_b)
    );
    for (cid, root_b, br_b, msg, serial, ms) in [
        (
            main_head_commit.as_slice(),
            main_head_root.as_bytes(),
            main_branch_id.as_slice(),
            "main commit",
            2,
            1000,
        ),
        (
            dev_head_commit.as_slice(),
            dev_head_root.as_bytes(),
            dev_branch_id.as_slice(),
            "dev commit",
            3,
            1001,
        ),
    ] {
        let _ = writeln!(
            ndj,
            r#"{{"type":"row","table":"commit","row":{{"commit_id":"{}","layer_stack_id":"{}","root_id":"{}","parent_commit_id":null,"base_layer_id":"{}","second_parent_id":null,"branch_id":"{}","via":1,"message":"{msg}","merged_from_id":null,"created_ms":{ms},"logical":40,"new_canonical":10,"new_stored":10,"new_metadata":10,"lww_b64":"","displaced_id":null,"attempt":null,"history_serial":{serial},"caller":"tester"}}}}"#,
            hex_enc(cid),
            hex_enc(&stack_b),
            hex_enc(root_b),
            hex_enc(&gen_layer_b),
            hex_enc(br_b)
        );
    }
    for (bid, name, head) in [
        (
            main_branch_id.as_slice(),
            "main",
            Some(main_head_commit.as_slice()),
        ),
        (
            dev_branch_id.as_slice(),
            "dev",
            Some(dev_head_commit.as_slice()),
        ),
        (retired_br_id.as_slice(), "old-br", None),
    ] {
        let head_json = head
            .map(|h| format!(r#""{}""#, hex_enc(h)))
            .unwrap_or_else(|| "null".to_owned());
        let _ = writeln!(
            ndj,
            r#"{{"type":"row","table":"branch","row":{{"branch_id":"{}","layer_stack_id":"{}","name":"{name}","base_layer_id":"{}","forked_from_id":null,"head_commit_id":{head_json}}}}}"#,
            hex_enc(bid),
            hex_enc(&stack_b),
            hex_enc(&gen_layer_b)
        );
    }
    let _ = writeln!(
        ndj,
        r#"{{"type":"row","table":"layer_lineage","row":{{"layer_id":"{}","layer_stack_id":"{}","height":0,"overwrote_count":0}}}}"#,
        hex_enc(&gen_layer_b),
        hex_enc(&stack_b)
    );
    for (cid, serial) in [
        (main_head_commit.as_slice(), 2),
        (dev_head_commit.as_slice(), 3),
    ] {
        let _ = writeln!(
            ndj,
            r#"{{"type":"row","table":"commit_lineage","row":{{"commit_id":"{}","run":"{}","depth":1,"newest":{serial},"merged":null}}}}"#,
            hex_enc(cid),
            hex_enc(cid)
        );
    }
    let _ = writeln!(
        ndj,
        r#"{{"type":"row","table":"branch_retired","row":{{"branch_id":"{}","removed_ms":500}}}}"#,
        hex_enc(retired_br_id.as_slice())
    );
    let _ = writeln!(
        ndj,
        r#"{{"type":"row","table":"project_epoch","row":{{"layer_stack_id":"{}","epoch":7}}}}"#,
        hex_enc(&stack_b)
    );
    let _ = writeln!(
        ndj,
        r#"{{"type":"footer","snapshot_seq":{snapshot_seq},"row_count":{row_count}}}"#
    );

    let post_seq = snapshot_seq + 1;
    let post_payload = format!(
        r#"{{"publication":null,"binding_hint_blocks":[],"commit":{{"commit_id":"{}","layer_stack_id":"{}","root_id":"{}","parent_commit_id":"{}","base_layer_id":"{}","second_parent_id":null,"branch_id":"{}","via":1,"message":"post-snap","merged_from_id":null,"created_ms":1002,"logical":0,"new_canonical":0,"new_stored":0,"new_metadata":0,"lww_b64":"","displaced_id":null,"attempt":null,"history_serial":4,"caller":null}},"commit_lineage":{{"commit_id":"{}","run":"{}","depth":2,"newest":4,"merged":null}},"branch_advance":{{"branch_id":"{}","head_commit_id":"{}"}}}}"#,
        hex_enc(post_commit_id.as_slice()),
        hex_enc(&stack_b),
        hex_enc(post_commit_root.as_bytes()),
        hex_enc(main_head_commit.as_slice()),
        hex_enc(&gen_layer_b),
        hex_enc(main_branch_id.as_slice()),
        hex_enc(post_commit_id.as_slice()),
        hex_enc(main_head_commit.as_slice()),
        hex_enc(main_branch_id.as_slice()),
        hex_enc(post_commit_id.as_slice()),
    );

    Fixture {
        cfg,
        stack_id,
        base_layer_id: gen_layer_id,
        main_branch_id,
        dev_branch_id,
        main_head_commit,
        dev_head_commit,
        object_ids,
        snapshot_ndjson: ndj.into_bytes(),
        snapshot_bin: bin,
        post_snapshot_change: (post_seq, "commit_fused".to_owned(), post_payload),
        post_commit_id,
        post_commit_root,
    }
}

fn setup_server(srv: &MockStoreServer, f: &Fixture, snap_seq: u64, head_seq: u64) {
    let mut st = srv.state.lock().unwrap();
    st.binding_key = f.cfg.binding_key.clone();
    st.binding_hex = hex_enc(&f.cfg.binding_key);
    st.catalog_id = CatalogId::derive(&f.cfg.binding_key).unwrap().to_bytes();
    st.catalog_id_hex = hex_enc(&st.catalog_id);
    st.r2_prefix = "tenant-1/".to_owned();
    st.head_seq = head_seq;
    st.snapshot_seq = snap_seq;
    st.compacted_seq = snap_seq;
    st.next_serial = 5;
    st.snapshot_ndjson = f.snapshot_ndjson.clone();
    st.snapshot_bin = f.snapshot_bin.clone();
    st.stack_id_hex = hex_enc(f.stack_id.as_slice());
    st.genesis_layer_hex = hex_enc(f.base_layer_id.as_slice());
    st.changes = if head_seq > snap_seq {
        vec![f.post_snapshot_change.clone()]
    } else {
        Vec::new()
    };
}

fn selection(port: u16, cache_dir: &std::path::Path) -> CloudflareSelection {
    let mut sel = CloudflareSelection::new(
        format!("http://127.0.0.1:{port}"),
        "rec-store",
        "tok",
        CloudflareR2Config {
            endpoint: format!("http://127.0.0.1:{port}"),
            bucket: "packs".to_owned(),
            prefix: "tenant-1".to_owned(),
            region: "auto".to_owned(),
            access_key: "ak".to_owned(),
            secret_key: "sk".to_owned(),
            allow_tls: false,
            allow_endpoint_path: true,
        },
        cache_dir,
    );
    sel.prefetch_max_packs = 0;
    sel
}

fn state_fingerprint(handles: &CloudflareHandles, f: &Fixture) -> [u8; 32] {
    let mut h = Sha256::new();
    for bid in [f.main_branch_id, f.dev_branch_id] {
        let br = handles.history.branch(bid).unwrap().expect("branch exists");
        h.update(br.id.as_slice());
        h.update(br.base_layer.as_slice());
        h.update(
            br.head_commit
                .map(|c| c.as_slice().to_vec())
                .unwrap_or_default(),
        );
        if let Some(cid) = br.head_commit {
            let c = handles.history.commit(cid).unwrap().expect("commit exists");
            h.update(c.root.as_bytes());
        }
    }
    let stack = handles
        .history
        .layer_stack(f.stack_id)
        .unwrap()
        .expect("stack");
    h.update(stack.head_layer.as_slice());
    let stats = handles.history.statistics().unwrap();
    h.update(stats.logical.to_le_bytes());
    h.update(stats.canonical.to_le_bytes());
    h.update(stats.stored.to_le_bytes());
    let mut located = Vec::new();
    handles.storage.locate(&f.object_ids, &mut located).unwrap();
    h.update((located.len() as u64).to_le_bytes());
    for row in &located {
        h.update(row.location.object_id.as_bytes());
        h.update(row.location.canonical_length.to_le_bytes());
        h.update(row.pack.pack_id.to_le_bytes());
    }
    h.finalize().into()
}

#[test]
fn parity_between_binary_snapshot_and_ndjson_with_branch_switch_and_subsequent_commit() {
    let f = build_fixture(10);
    let srv_bin = MockStoreServer::start();
    setup_server(&srv_bin, &f, 10, 11);

    let dir_bin = TempDir::new("parity-bin");
    let h_bin = CloudflareHandles::open_writable(
        &selection(srv_bin.port, dir_bin.path()),
        &f.cfg.binding_key,
        f.cfg.cursor_key,
    )
    .unwrap();
    {
        let st = srv_bin.state.lock().unwrap();
        assert_eq!(
            st.count("GET /v1/snapshot?format=bin"),
            1,
            "counts: {:?}",
            st.counts
        );
        assert_eq!(st.count("GET /v1/snapshot"), 1, "counts: {:?}", st.counts);
    }

    // Build NDJSON baseline on separate server/dir
    let srv_ndj = MockStoreServer::start();
    setup_server(&srv_ndj, &f, 10, 11);
    // Force server to send NDJSON directly
    let dir_ndj = TempDir::new("parity-ndj");
    // Use invalid magic in bin_mode to force NDJSON path on srv_ndj
    srv_ndj.state.lock().unwrap().bin_mode = BinMode::Custom(b"NOTABIN!".to_vec());
    let h_ndj = CloudflareHandles::open_writable(
        &selection(srv_ndj.port, dir_ndj.path()),
        &f.cfg.binding_key,
        f.cfg.cursor_key,
    )
    .unwrap();

    // Parity of heads, tree/object locations, stats, and SHA-256 fingerprint
    assert_eq!(state_fingerprint(&h_bin, &f), state_fingerprint(&h_ndj, &f));
    assert_eq!(
        h_bin
            .history
            .branch(f.main_branch_id)
            .unwrap()
            .unwrap()
            .head_commit,
        Some(f.post_commit_id)
    );
    assert_eq!(
        h_bin
            .history
            .branch(f.dev_branch_id)
            .unwrap()
            .unwrap()
            .head_commit,
        Some(f.dev_head_commit)
    );
    // Retired branch must remain hidden
    let retired_id = BranchId::named(f.stack_id, &HistoryName::new("old-br").unwrap());
    assert!(h_bin.history.branch(retired_id).unwrap().is_none());

    // Subsequent commit on both recovered writable handles produces identical CommitId
    let next_root = ObjectId::from_bytes(&oid_bytes(5, 99)).unwrap();
    let req = CommitRequest {
        branch: f.main_branch_id,
        expected_head: Some(f.post_commit_id),
        expected_base: f.base_layer_id,
        expected_root: f.post_commit_root,
        candidate_root: next_root,
        profile: ObjectId::from_bytes(&oid_bytes(4, 1)).unwrap(),
        scope: ObjectId::from_bytes(&oid_bytes(3, 1)).unwrap(),
        second_parent: None,
        required_head: Some(NodeId::Commit(f.post_commit_id)),
        force: false,
        meta: CommitMeta {
            branch: Some(f.main_branch_id),
            via: CommitVia::Workspace,
            message: None,
            merged_from: None,
            time_ms: 1000,
            statistics: CommitStatistics::default(),
            lww: Vec::new(),
            lww_truncated: false,
            units: Vec::new(),
            displaced: None,
            attempt: Some(CommitAttempt::from_slice(&[0x55; 16]).unwrap()),
            caller: None,
        },
    };
    let out_bin = h_bin
        .history
        .committer()
        .commit(None, f.stack_id, &req, &[])
        .unwrap();
    let out_ndj = h_ndj
        .history
        .committer()
        .commit(None, f.stack_id, &req, &[])
        .unwrap();
    match (out_bin, out_ndj) {
        (
            CommitOutcome::Committed { record: a, .. },
            CommitOutcome::Committed { record: b, .. },
        ) => {
            assert_eq!(a.id, b.id);
        }
        other => panic!("expected Committed pair, got {other:?}"),
    }
    assert_eq!(state_fingerprint(&h_bin, &f), state_fingerprint(&h_ndj, &f));

    h_bin.close();
    h_ndj.close();
}

#[test]
fn corrupt_snapshot_variants_fall_back_safely_and_reject_double_corruption() {
    let f = build_fixture(10);
    let mut bad_magic = f.snapshot_bin.clone();
    bad_magic[0] ^= 0xff;

    let mut bad_checksum = f.snapshot_bin.clone();
    let last = bad_checksum.len() - 1;
    bad_checksum[last] ^= 0x01;

    let mut bad_payload_byte = f.snapshot_bin.clone();
    let mid = bad_payload_byte.len() / 2;
    bad_payload_byte[mid] ^= 0x80;

    let truncated = f.snapshot_bin[..f.snapshot_bin.len() - 20].to_vec();

    // Corrupt header binding_digest (last 32 bytes before first 0x02 batch frame)
    let mut bad_binding = f.snapshot_bin.clone();
    // Header layout: 8(magic)+1(tag)+4(ver)+32(cid)+8(inc)+8(seq)+1(prefix_len=9)+9("tenant-1/") = 71..103
    bad_binding[75] ^= 0xff;

    // Corrupt header catalog_id
    let mut bad_cid = f.snapshot_bin.clone();
    bad_cid[15] ^= 0xff;

    // Corrupt header snapshot_seq < compacted_seq (0 < 10)
    let mut bad_seq = f.snapshot_bin.clone();
    bad_seq[53..61].copy_from_slice(&0u64.to_le_bytes());

    for (name, bytes) in [
        ("bad_magic", bad_magic),
        ("bad_checksum", bad_checksum),
        ("bad_payload_byte", bad_payload_byte),
        ("truncated", truncated),
        ("bad_binding", bad_binding),
        ("bad_cid", bad_cid),
        ("bad_seq", bad_seq),
    ] {
        let srv = MockStoreServer::start();
        setup_server(&srv, &f, 10, 11);
        srv.state.lock().unwrap().bin_mode = BinMode::Custom(bytes);

        let dir = TempDir::new(name);
        let h = CloudflareHandles::open_read_only(
            &selection(srv.port, dir.path()),
            &f.cfg.binding_key,
            f.cfg.cursor_key,
        )
        .unwrap_or_else(|e| panic!("{name} failed fallback: {e:?}"));
        assert_eq!(
            srv.state.lock().unwrap().count("GET /v1/snapshot"),
            2,
            "{name} must try ?format=bin then fall back once to NDJSON"
        );
        assert_eq!(
            h.history
                .branch(f.main_branch_id)
                .unwrap()
                .unwrap()
                .head_commit,
            Some(f.post_commit_id)
        );
        h.close();
    }

    // Both binary AND NDJSON corrupt -> must fail cleanly without leaving catalog.sqlite
    let srv_double = MockStoreServer::start();
    setup_server(&srv_double, &f, 10, 11);
    {
        let mut st = srv_double.state.lock().unwrap();
        st.bin_mode = BinMode::Custom(b"GARBAGE".to_vec());
        st.corrupt_ndjson = true;
    }
    let dir_double = TempDir::new("double-corrupt");
    let err = CloudflareHandles::open_read_only(
        &selection(srv_double.port, dir_double.path()),
        &f.cfg.binding_key,
        f.cfg.cursor_key,
    )
    .err()
    .expect("double corruption must fail");
    assert_eq!(err, PersistenceError::Malformed);
    // Ensure no half-baked catalog.sqlite exists on disk
    let store_sub = dir_double.path().join("cloudflare");
    if store_sub.exists() {
        for entry in std::fs::read_dir(&store_sub).unwrap().flatten() {
            assert!(!entry.path().join("catalog.sqlite").exists());
        }
    }
}

#[test]
fn concurrent_cold_opens_interrupted_drop_and_gc_compaction_reset() {
    let f = build_fixture(10);
    let srv = MockStoreServer::start();
    setup_server(&srv, &f, 10, 11);

    // 1. Interrupted TCP drop mid-binary-stream obeys One-Attempt Rule (no silent retry)
    srv.state.lock().unwrap().bin_mode = BinMode::DropMidStream;
    let dir_drop = TempDir::new("drop-mid");
    let err = CloudflareHandles::open_read_only(
        &selection(srv.port, dir_drop.path()),
        &f.cfg.binding_key,
        f.cfg.cursor_key,
    )
    .err()
    .expect("dropped snapshot stream must fail");
    assert_eq!(err, PersistenceError::Uncertain);
    assert_eq!(
        srv.state.lock().unwrap().count("GET /v1/snapshot"),
        1,
        "dropped stream must NOT silently retry"
    );

    // Explicit subsequent open succeeds once server is healthy
    srv.state.lock().unwrap().bin_mode = BinMode::Valid;
    let h_retry = CloudflareHandles::open_read_only(
        &selection(srv.port, dir_drop.path()),
        &f.cfg.binding_key,
        f.cfg.cursor_key,
    )
    .unwrap();
    assert_eq!(
        h_retry
            .history
            .branch(f.main_branch_id)
            .unwrap()
            .unwrap()
            .head_commit,
        Some(f.post_commit_id)
    );
    h_retry.close();

    // 2. Concurrent cold opens racing on the same empty cache_dir
    let dir_race = TempDir::new("race");
    std::thread::scope(|scope| {
        let mut threads = Vec::new();
        for _ in 0..4 {
            threads.push(scope.spawn(|| {
                let h = CloudflareHandles::open_read_only(
                    &selection(srv.port, dir_race.path()),
                    &f.cfg.binding_key,
                    f.cfg.cursor_key,
                )
                .expect("concurrent cold open");
                assert_eq!(
                    h.history
                        .branch(f.main_branch_id)
                        .unwrap()
                        .unwrap()
                        .head_commit,
                    Some(f.post_commit_id)
                );
                h.close();
            }));
        }
        for t in threads {
            t.join().unwrap();
        }
    });

    // 3. GC / compaction advances compacted_seq past local applied_seq -> reset_required triggers binary rehydrate
    let f2 = build_fixture(25);
    {
        let mut st = srv.state.lock().unwrap();
        st.snapshot_seq = 25;
        st.compacted_seq = 25;
        st.head_seq = 26;
        st.snapshot_bin = f2.snapshot_bin.clone();
        st.snapshot_ndjson = f2.snapshot_ndjson.clone();
        st.changes = vec![f2.post_snapshot_change.clone()];
        st.reset_counts();
    }
    let h_reset = CloudflareHandles::open_read_only(
        &selection(srv.port, dir_race.path()),
        &f2.cfg.binding_key,
        f2.cfg.cursor_key,
    )
    .unwrap();
    assert_eq!(
        srv.state
            .lock()
            .unwrap()
            .count("GET /v1/snapshot?format=bin"),
        1
    );
    assert_eq!(
        h_reset
            .history
            .branch(f2.main_branch_id)
            .unwrap()
            .unwrap()
            .head_commit,
        Some(f2.post_commit_id)
    );
    assert_eq!(f.main_head_commit, f2.main_head_commit);
    h_reset.close();
}

#[test]
fn post_footer_transport_drop_snapshot_seq0_fk_partial_inline_and_probe_safety() {
    let f = build_fixture(10);
    let srv = MockStoreServer::start();
    setup_server(&srv, &f, 10, 11);

    // 1. Chunked transport drop right after valid LFSEND01 footer must fail in 1 attempt
    //    with Uncertain (NOT Integrity -> no silent NDJSON fallback).
    srv.state.lock().unwrap().bin_mode = BinMode::DropAfterFooter;
    let dir_post_drop = TempDir::new("post-footer-drop");
    let err = match CloudflareHandles::open_read_only(
        &selection(srv.port, dir_post_drop.path()),
        &f.cfg.binding_key,
        f.cfg.cursor_key,
    ) {
        Ok(_) => panic!("post-footer chunk drop must fail"),
        Err(e) => e,
    };
    assert!(
        matches!(err, PersistenceError::Uncertain),
        "post-footer chunk drop must map to Uncertain, got {err:?}"
    );
    assert_eq!(
        srv.state.lock().unwrap().count("GET /v1/snapshot"),
        1,
        "post-footer transport error must NOT fall back to NDJSON"
    );

    // 2. snapshot_seq == 0 with partial inline_sync + follow-up /v1/sync page:
    //    must apply inline entries once without double-counting sync_entries.
    let srv_log = MockStoreServer::start();
    setup_server(&srv_log, &f, 0, 2);
    {
        let mut st = srv_log.state.lock().unwrap();
        st.snapshot_bin.clear();
        st.snapshot_ndjson.clear();
        let init_payload = format!(
            r#"{{"layer_stack":{{"id":"{}","name":"main-stack","scope":"{}","profile":"{}","head_layer":"{}"}},"genesis_layer":{{"layer_id":"{}","root_id":"{}","logical":1,"history_serial":1}}}}"#,
            hex_enc(f.stack_id.as_slice()),
            hex_enc(&oid_bytes(3, 1)),
            hex_enc(&oid_bytes(4, 1)),
            hex_enc(f.base_layer_id.as_slice()),
            hex_enc(f.base_layer_id.as_slice()),
            hex_enc(&oid_bytes(2, 0)),
        );
        let br_payload = format!(
            r#"{{"snapshot":{{"branch":{{"id":"{}","stack":"{}","name":"main","base_layer":"{}","forked_from":null,"head_commit":null}}}}}}"#,
            hex_enc(f.main_branch_id.as_slice()),
            hex_enc(f.stack_id.as_slice()),
            hex_enc(f.base_layer_id.as_slice()),
        );
        let br2_payload = format!(
            r#"{{"snapshot":{{"branch":{{"id":"{}","stack":"{}","name":"dev","base_layer":"{}","forked_from":null,"head_commit":null}}}}}}"#,
            hex_enc(f.dev_branch_id.as_slice()),
            hex_enc(f.stack_id.as_slice()),
            hex_enc(f.base_layer_id.as_slice()),
        );
        st.head_seq = 3;
        st.open_inline_limit = Some(2);
        st.changes = vec![
            (1, "initialize_layerstack".to_owned(), init_payload),
            (2, "fork".to_owned(), br_payload),
            (3, "fork".to_owned(), br2_payload),
        ];
    }
    let dir_partial = TempDir::new("partial-inline");
    let h_partial = CloudflareHandles::open_read_only(
        &selection(srv_log.port, dir_partial.path()),
        &f.cfg.binding_key,
        f.cfg.cursor_key,
    )
    .unwrap();
    let report = catalog_open_report(&h_partial);
    assert_eq!(
        report.sync_entries, 3,
        "inline entries must not be double-counted: {report:?}"
    );
    {
        let st = srv_log.state.lock().unwrap();
        assert_eq!(
            st.count("GET /v1/sync?after_seq=2&limit=256"),
            1,
            "counts: {:?}",
            st.counts
        );
        assert_eq!(
            st.count("GET /v1/sync?after_seq=0&limit=256"),
            0,
            "counts: {:?}",
            st.counts
        );
    }
    assert!(h_partial.history.branch(f.dev_branch_id).unwrap().is_some());
    h_partial.close();
    drop(h_partial);

    // 3. probe_since_seq safety: non-WAL journal mode or bad catalog_incarnation forces cold_inline_sync (no since_seq).
    let db_path = dir_partial
        .path()
        .join("cloudflare")
        .join(hex_enc(
            &Sha256::digest(
                selection(srv_log.port, dir_partial.path())
                    .store_key
                    .as_bytes(),
            )[..16],
        ))
        .join("catalog.sqlite");
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;")
            .unwrap();
    }
    srv_log.state.lock().unwrap().reset_counts();
    let h_re = CloudflareHandles::open_read_only(
        &selection(srv_log.port, dir_partial.path()),
        &f.cfg.binding_key,
        f.cfg.cursor_key,
    )
    .unwrap();
    assert!(
        !catalog_open_report(&h_re).warm_hit,
        "non-WAL cache must NOT hit warm path"
    );
    h_re.close();
    drop(h_re);
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute(
            "UPDATE cf_sync_state SET catalog_incarnation = 2 WHERE id = 1",
            [],
        )
        .unwrap();
    }
    srv_log.state.lock().unwrap().reset_counts();
    let h_inc = CloudflareHandles::open_read_only(
        &selection(srv_log.port, dir_partial.path()),
        &f.cfg.binding_key,
        f.cfg.cursor_key,
    )
    .unwrap();
    assert!(
        !catalog_open_report(&h_inc).warm_hit,
        "invalid incarnation must NOT hit warm path"
    );
    h_inc.close();
    drop(h_inc);

    // 4. snapshot_seq == 0 staging path must run PRAGMA foreign_key_check (rejecting FK violation).
    let srv_fk = MockStoreServer::start();
    setup_server(&srv_fk, &f, 0, 1);
    {
        let mut st = srv_fk.state.lock().unwrap();
        st.snapshot_bin.clear();
        st.snapshot_ndjson.clear();
        st.head_seq = 1;
        st.open_inline_limit = None;
        // branch referencing missing layer_stack_id passes apply under foreign_keys=OFF and must be caught by PRAGMA foreign_key_check.
        let orphan_branch = format!(
            r#"{{"snapshot":{{"branch":{{"id":"{}","stack":"{}","name":"orphan","base_layer":"{}","forked_from":null,"head_commit":null}}}}}}"#,
            hex_enc(f.main_branch_id.as_slice()),
            hex_enc(f.stack_id.as_slice()),
            hex_enc(f.base_layer_id.as_slice()),
        );
        st.changes = vec![(1, "fork".to_owned(), orphan_branch)];
    }
    let dir_fk = TempDir::new("fk-seq0");
    let fk_err = match CloudflareHandles::open_read_only(
        &selection(srv_fk.port, dir_fk.path()),
        &f.cfg.binding_key,
        f.cfg.cursor_key,
    ) {
        Ok(_) => panic!("snapshot_seq==0 FK violation must fail"),
        Err(e) => e,
    };
    assert!(
        matches!(fk_err, PersistenceError::Malformed),
        "snapshot_seq==0 FK violation must fail with Malformed, got {fk_err:?}"
    );
}

#[test]
fn ensure_current_reset_no_deadlock_and_busy_wal_sidecar_isolation() {
    let f = build_fixture(10);
    let f2 = build_fixture(25);

    // 1. ensure_current -> sync_locked_with_stats -> reset_from_open_with_lock under held LockExclusive
    //    must not self-deadlock on catalog.rehydrate.lock (both HTTP 409 compacted and reset_required:true).
    for use_409 in [true, false] {
        let srv = MockStoreServer::start();
        setup_server(&srv, &f, 0, 2);
        {
            let mut st = srv.state.lock().unwrap();
            st.snapshot_bin.clear();
            st.snapshot_ndjson.clear();
            let init_payload = format!(
                r#"{{"layer_stack":{{"id":"{}","name":"main-stack","scope":"{}","profile":"{}","head_layer":"{}"}},"genesis_layer":{{"layer_id":"{}","root_id":"{}","logical":1,"history_serial":1}}}}"#,
                hex_enc(f.stack_id.as_slice()),
                hex_enc(&oid_bytes(3, 1)),
                hex_enc(&oid_bytes(4, 1)),
                hex_enc(f.base_layer_id.as_slice()),
                hex_enc(f.base_layer_id.as_slice()),
                hex_enc(&oid_bytes(2, 0)),
            );
            let br_payload = format!(
                r#"{{"snapshot":{{"branch":{{"id":"{}","stack":"{}","name":"main","base_layer":"{}","forked_from":null,"head_commit":null}}}}}}"#,
                hex_enc(f.main_branch_id.as_slice()),
                hex_enc(f.stack_id.as_slice()),
                hex_enc(f.base_layer_id.as_slice()),
            );
            st.head_seq = 2;
            st.open_inline_limit = Some(1);
            st.changes = vec![
                (1, "initialize_layerstack".to_owned(), init_payload),
                (2, "fork".to_owned(), br_payload),
            ];
            st.sync_compacted_once = Some(CompactionTransition {
                use_409,
                snap_seq: 25,
                head_seq: 26,
                snapshot_bin: f2.snapshot_bin.clone(),
                snapshot_ndjson: f2.snapshot_ndjson.clone(),
                changes: vec![f2.post_snapshot_change.clone()],
            });
        }

        let dir = TempDir::new("no-deadlock");
        let h = CloudflareHandles::open_read_only(
            &selection(srv.port, dir.path()),
            &f.cfg.binding_key,
            f.cfg.cursor_key,
        )
        .unwrap();
        assert_eq!(
            h.history
                .branch(f2.main_branch_id)
                .unwrap()
                .unwrap()
                .head_commit,
            Some(f2.post_commit_id)
        );
        {
            let st = srv.state.lock().unwrap();
            assert_eq!(st.count("POST /v1/open"), 2);
            let reset_open_body = st.open_bodies.last().unwrap();
            assert!(reset_open_body.contains("\"r2_prefix\":\"tenant-1/\""));
            assert!(reset_open_body.contains("\"cold_inline_sync\":true"));
        }
        h.close();
    }

    // 2. Active external WAL reader pinning uncheckpointed WAL frames must fail rehydrate
    //    with PersistenceError::Busy instead of renaming over catalog.sqlite and replaying stale WAL.
    let srv_wal = MockStoreServer::start();
    setup_server(&srv_wal, &f, 10, 11);
    let dir_wal = TempDir::new("wal-pin");
    let h1 = CloudflareHandles::open_read_only(
        &selection(srv_wal.port, dir_wal.path()),
        &f.cfg.binding_key,
        f.cfg.cursor_key,
    )
    .unwrap();
    h1.close();
    drop(h1);

    let db_path = dir_wal
        .path()
        .join("cloudflare")
        .join(hex_enc(
            &Sha256::digest(selection(srv_wal.port, dir_wal.path()).store_key.as_bytes())[..16],
        ))
        .join("catalog.sqlite");

    // Hold an external reader snapshot transaction while an uncheckpointed WAL frame exists on disk.
    let ext_ro =
        rusqlite::Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    ext_ro
        .execute_batch("BEGIN DEFERRED; SELECT COUNT(*) FROM branch;")
        .unwrap();

    let phantom_branch_id = BranchId::named(f.stack_id, &HistoryName::new("phantom-wal").unwrap());
    {
        let ext_rw = rusqlite::Connection::open(&db_path).unwrap();
        ext_rw
            .execute_batch("PRAGMA wal_autocheckpoint = 0;")
            .unwrap();
        ext_rw
            .execute(
                "INSERT INTO branch (branch_id, layer_stack_id, name, base_layer_id, forked_from_id, head_commit_id)
                 VALUES (?1, ?2, 'phantom-wal', ?3, NULL, NULL)",
                rusqlite::params![
                    phantom_branch_id.as_slice(),
                    f.stack_id.as_slice(),
                    f.base_layer_id.as_slice(),
                ],
            )
            .unwrap();
    }

    // Advance server compaction past seq 10 -> rehydrate must refuse with Busy while ext_ro pins WAL.
    {
        let mut st = srv_wal.state.lock().unwrap();
        st.snapshot_seq = 25;
        st.compacted_seq = 25;
        st.head_seq = 26;
        st.snapshot_bin = f2.snapshot_bin.clone();
        st.snapshot_ndjson = f2.snapshot_ndjson.clone();
        st.changes = vec![f2.post_snapshot_change.clone()];
    }
    let busy_err = match CloudflareHandles::open_read_only(
        &selection(srv_wal.port, dir_wal.path()),
        &f2.cfg.binding_key,
        f2.cfg.cursor_key,
    ) {
        Ok(_) => panic!("active WAL reader pinning uncheckpointed WAL must return Busy"),
        Err(e) => e,
    };
    assert!(
        matches!(busy_err, PersistenceError::Busy),
        "expected Busy when WAL sidecars/checkpoint blocked, got {busy_err:?}"
    );

    // Release external reader pin -> retry opens cleanly, drops stale WAL, and never replays phantom-wal.
    ext_ro.execute_batch("COMMIT;").unwrap();
    drop(ext_ro);

    let h2 = CloudflareHandles::open_read_only(
        &selection(srv_wal.port, dir_wal.path()),
        &f2.cfg.binding_key,
        f2.cfg.cursor_key,
    )
    .unwrap();
    assert_eq!(
        h2.history
            .branch(f2.main_branch_id)
            .unwrap()
            .unwrap()
            .head_commit,
        Some(f2.post_commit_id)
    );
    assert!(
        h2.history.branch(phantom_branch_id).unwrap().is_none(),
        "stale WAL frames must never be replayed onto rehydrated catalog"
    );
    h2.close();
}

#[test]
fn pre_rename_concurrent_reader_lease_cannot_poison_post_rehydrate_pool() {
    let f = build_fixture(10);
    let f2 = build_fixture(25);
    let srv = MockStoreServer::start();
    setup_server(&srv, &f, 0, 1);
    {
        let mut st = srv.state.lock().unwrap();
        st.snapshot_bin.clear();
        st.snapshot_ndjson.clear();
        let init_payload = format!(
            r#"{{"layer_stack":{{"id":"{}","name":"main-stack","scope":"{}","profile":"{}","head_layer":"{}"}},"genesis_layer":{{"layer_id":"{}","root_id":"{}","logical":1,"history_serial":1}}}}"#,
            hex_enc(f.stack_id.as_slice()),
            hex_enc(&oid_bytes(3, 1)),
            hex_enc(&oid_bytes(4, 1)),
            hex_enc(f.base_layer_id.as_slice()),
            hex_enc(f.base_layer_id.as_slice()),
            hex_enc(&oid_bytes(2, 0)),
        );
        st.changes = vec![(1, "initialize_layerstack".to_owned(), init_payload)];
    }

    let dir = TempDir::new("epoch-race");
    let handles = Arc::new(
        CloudflareHandles::open_read_only(
            &selection(srv.port, dir.path()),
            &f.cfg.binding_key,
            f.cfg.cursor_key,
        )
        .unwrap(),
    );
    assert_eq!(
        with_catalog_reader_lease(&handles, |seq, objs| (seq, objs)).unwrap(),
        (1, 0)
    );
    assert!(handles.history.branch(f2.main_branch_id).unwrap().is_none());

    let db_path = dir
        .path()
        .join("cloudflare")
        .join(hex_enc(
            &Sha256::digest(selection(srv.port, dir.path()).store_key.as_bytes())[..16],
        ))
        .join("catalog.sqlite");

    // 1. Hold a pre-rename ReaderLease opened after initial reset_connections_locked()
    //    and before fs::rename(&staging, &db_path), complete rehydration to seq=26 (32 objects),
    //    drop the stale ReaderLease afterwards, and verify subsequent reads never see the old inode.
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
    {
        let mut st = srv.state.lock().unwrap();
        st.snapshot_gate = Some(SnapshotGate {
            entered: entered_tx,
            resume: resume_rx,
        });
        st.sync_compacted_once = Some(CompactionTransition {
            use_409: false,
            snap_seq: 25,
            head_seq: 26,
            snapshot_bin: f2.snapshot_bin.clone(),
            snapshot_ndjson: f2.snapshot_ndjson.clone(),
            changes: vec![f2.post_snapshot_change.clone()],
        });
    }

    let h_rehydrate = Arc::clone(&handles);
    let rehydrate_thread = std::thread::spawn(move || h_rehydrate.storage.sync_catalog().unwrap());

    entered_rx.recv().unwrap();
    {
        let c = rusqlite::Connection::open(&db_path).unwrap();
        c.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;")
            .unwrap();
    }

    let (lease_ready_tx, lease_ready_rx) = std::sync::mpsc::sync_channel(1);
    let (drop_lease_tx, drop_lease_rx) = std::sync::mpsc::sync_channel(1);
    let h_reader = Arc::clone(&handles);
    let reader_thread = std::thread::spawn(move || {
        with_catalog_reader_lease(&h_reader, |seq, objs| {
            assert_eq!(
                (seq, objs),
                (1, 0),
                "concurrent reader must open the pre-rename catalog inode"
            );
            lease_ready_tx.send(()).unwrap();
            drop_lease_rx.recv().unwrap();
            (seq, objs)
        })
        .unwrap()
    });

    lease_ready_rx.recv().unwrap();
    resume_tx.send(()).unwrap();
    assert_eq!(rehydrate_thread.join().unwrap(), 26);

    // Drop the pre-rename ReaderLease AFTER rehydration has seeded pool.1.
    drop_lease_tx.send(()).unwrap();
    assert_eq!(reader_thread.join().unwrap(), (1, 0));

    for _ in 0..8 {
        assert_eq!(
            with_catalog_reader_lease(&handles, |seq, objs| (seq, objs)).unwrap(),
            (26, f2.object_ids.len() as u64),
            "stale pre-rename reader connection must never be returned to pool.1"
        );
        let mut located = Vec::new();
        handles
            .storage
            .locate(&f2.object_ids, &mut located)
            .unwrap();
        assert_eq!(located.len(), f2.object_ids.len());
        assert_eq!(
            handles
                .history
                .branch(f2.main_branch_id)
                .unwrap()
                .expect("post-rehydrate main branch must be visible")
                .head_commit,
            Some(f2.post_commit_id)
        );
    }

    // 2. A concurrent WAL reader that finishes during snapshot download and returns its
    //    WAL connection to pool.1 must not cause prepare_existing_catalog_for_replace to fail with Busy.
    let f3 = build_fixture(40);
    let (entered2_tx, entered2_rx) = std::sync::mpsc::sync_channel(1);
    let (resume2_tx, resume2_rx) = std::sync::mpsc::sync_channel(1);
    {
        let mut st = srv.state.lock().unwrap();
        st.snapshot_gate = Some(SnapshotGate {
            entered: entered2_tx,
            resume: resume2_rx,
        });
        st.sync_compacted_once = Some(CompactionTransition {
            use_409: false,
            snap_seq: 40,
            head_seq: 41,
            snapshot_bin: f3.snapshot_bin.clone(),
            snapshot_ndjson: f3.snapshot_ndjson.clone(),
            changes: vec![f3.post_snapshot_change.clone()],
        });
    }
    let h_rehydrate2 = Arc::clone(&handles);
    let rehydrate_thread2 =
        std::thread::spawn(move || h_rehydrate2.storage.sync_catalog().unwrap());
    entered2_rx.recv().unwrap();

    let mut mid_located = Vec::new();
    handles
        .storage
        .locate(&f2.object_ids, &mut mid_located)
        .unwrap();
    assert_eq!(mid_located.len(), f2.object_ids.len());

    resume2_tx.send(()).unwrap();
    assert_eq!(rehydrate_thread2.join().unwrap(), 41);
    assert_eq!(
        with_catalog_reader_lease(&handles, |seq, objs| (seq, objs)).unwrap(),
        (41, f3.object_ids.len() as u64)
    );

    handles.close();
}
