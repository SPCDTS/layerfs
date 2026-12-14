//! Empirical 4-workload read & prefetch benchmark for CloudflareStorage.
//!
//! Run with:
//! `cargo +1.85.1 run --release --locked -p layerfs-persistence --example cloudflare_read_bench`

use layerfs_content::{
    construct_bytes, read_all, ConstructionPolicy, ContentResult, FinalizedConsumer,
    FinalizedObject, ObjectId,
};
use layerfs_history::identity::{BranchId, CommitAttempt, HistoryName, LayerStackId, NodeId};
use layerfs_history::records::{
    CommitMeta, CommitRequest, CommitVia, ForkRequest, ForkSource, StackInitialization,
};
use layerfs_history::{CommitStatistics, HistoryCatalog, HistoryCatalogConfig};
use layerfs_persistence::{
    CloudflareHandles, CloudflareR2Config, CloudflareReadMetrics, CloudflareReadPolicy,
    CloudflareSelection,
};
use layerfs_storage::{KeptReads, Storage, StoragePolicy};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(1);
        let root = std::env::temp_dir();
        let p = root.join(format!(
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

#[derive(Default)]
struct ServerState {
    initialized: bool,
    incarnation: i64,
    binding_hex: String,
    catalog_id_hex: String,
    r2_prefix: String,
    trace_salt_hex: String,
    next_pack_id: i64,
    next_ordinal: i64,
    next_serial: i64,
    head_seq: u64,
    changes: Vec<(u64, String, String)>,
    r2_objects: BTreeMap<String, Vec<u8>>,
    stacks: BTreeMap<String, (String, String, String, String, String)>,
    branches: BTreeMap<String, (String, String, String, Option<String>)>,
    attempts: BTreeMap<String, String>,
    r2_delay: Duration,
    // Per-run counters (reset before each arm)
    r2_whole_gets: usize,
    r2_range_gets: usize,
    r2_wire_bytes: u64,
    r2_puts: usize,
    active_r2: usize,
    peak_active_r2: usize,
    pack_fetch_log: BTreeMap<String, Vec<Option<(usize, usize)>>>,
}

impl ServerState {
    fn reset_counters(&mut self) {
        self.r2_whole_gets = 0;
        self.r2_range_gets = 0;
        self.r2_wire_bytes = 0;
        self.active_r2 = 0;
        self.peak_active_r2 = 0;
        self.pack_fetch_log.clear();
    }

    fn duplicate_stats(&self) -> (usize, u64) {
        let mut dup_packs = 0usize;
        let mut dup_overlap_bytes = 0u64;
        for (path, reqs) in &self.pack_fetch_log {
            if reqs.len() > 1 {
                dup_packs += 1;
            }
            let obj_len = self.r2_objects.get(path).map_or(0, Vec::len);
            if obj_len == 0 || reqs.len() <= 1 {
                continue;
            }
            // Exact byte coverage counter to measure overlapping downloaded bytes.
            let mut counts = vec![0u16; obj_len];
            for req in reqs {
                let (s, e) = match req {
                    None => (0, obj_len),
                    Some((s, e)) => (*s, (*e).min(obj_len)),
                };
                for c in &mut counts[s..e] {
                    *c = c.saturating_add(1);
                }
            }
            for c in counts {
                if c > 1 {
                    dup_overlap_bytes += u64::from(c - 1);
                }
            }
        }
        (dup_packs, dup_overlap_bytes)
    }
}

struct MockServers {
    worker_url: String,
    r2_endpoint: String,
    state: Arc<Mutex<ServerState>>,
    stop: Arc<AtomicBool>,
    do_addr: SocketAddr,
    r2_addr: SocketAddr,
    threads: Vec<JoinHandle<()>>,
}

impl MockServers {
    fn start(r2_delay: Duration) -> Self {
        let state = Arc::new(Mutex::new(ServerState {
            incarnation: 1,
            next_pack_id: 1,
            next_ordinal: 1,
            next_serial: 1,
            r2_delay,
            ..Default::default()
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let do_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let r2_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let do_addr = do_listener.local_addr().unwrap();
        let r2_addr = r2_listener.local_addr().unwrap();
        do_listener.set_nonblocking(true).unwrap();
        r2_listener.set_nonblocking(true).unwrap();

        let t1 = spawn_accept_loop(do_listener, Arc::clone(&state), Arc::clone(&stop), true);
        let t2 = spawn_accept_loop(r2_listener, Arc::clone(&state), Arc::clone(&stop), false);

        Self {
            worker_url: format!("http://{do_addr}"),
            r2_endpoint: format!("http://{r2_addr}"),
            state,
            stop,
            do_addr,
            r2_addr,
            threads: vec![t1, t2],
        }
    }
}

impl Drop for MockServers {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.do_addr);
        let _ = TcpStream::connect(self.r2_addr);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

fn spawn_accept_loop(
    listener: TcpListener,
    state: Arc<Mutex<ServerState>>,
    stop: Arc<AtomicBool>,
    is_do: bool,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let st = Arc::clone(&state);
                    let sp = Arc::clone(&stop);
                    std::thread::spawn(move || handle_conn(stream, st, sp, is_do));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(_) => break,
            }
        }
    })
}

fn handle_conn(
    mut stream: TcpStream,
    state: Arc<Mutex<ServerState>>,
    stop: Arc<AtomicBool>,
    is_do: bool,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_nodelay(true);
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    while !stop.load(Ordering::Acquire) {
        let mut req_line = String::new();
        match reader.read_line(&mut req_line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let req_line = req_line.trim_end();
        if req_line.is_empty() {
            continue;
        }
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("");
        let target = parts.next().unwrap_or("/");
        let mut headers = BTreeMap::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        let len: usize = headers
            .get("content-length")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let mut body = vec![0u8; len];
        if len > 0 && reader.read_exact(&mut body).is_err() {
            return;
        }

        let delay = if !is_do {
            let mut st = state.lock().unwrap();
            st.active_r2 += 1;
            if st.active_r2 > st.peak_active_r2 {
                st.peak_active_r2 = st.active_r2;
            }
            st.r2_delay
        } else {
            Duration::ZERO
        };

        if !delay.is_zero() {
            std::thread::sleep(delay);
        }

        let (status, ctype, extra_headers, resp_bytes) = if is_do {
            dispatch_do(target, &body, &state)
        } else {
            let res = dispatch_r2(method, target, &headers, &body, &state);
            let mut st = state.lock().unwrap();
            st.active_r2 = st.active_r2.saturating_sub(1);
            res
        };

        let mut head = format!(
            "HTTP/1.1 {status} OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n",
            resp_bytes.len()
        );
        for (k, v) in extra_headers {
            head.push_str(&format!("{k}: {v}\r\n"));
        }
        head.push_str("\r\n");
        if stream.write_all(head.as_bytes()).is_err()
            || stream.write_all(&resp_bytes).is_err()
            || stream.flush().is_err()
        {
            return;
        }
    }
}

fn dispatch_r2(
    method: &str,
    target: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
    state: &Arc<Mutex<ServerState>>,
) -> (u16, &'static str, Vec<(&'static str, String)>, Vec<u8>) {
    let path = target.split('?').next().unwrap_or(target);
    let mut st = state.lock().unwrap();
    match method {
        "PUT" => {
            st.r2_puts += 1;
            st.r2_objects.insert(path.to_owned(), body.to_vec());
            (200, "application/octet-stream", Vec::new(), Vec::new())
        }
        "GET" => {
            let Some(data) = st.r2_objects.get(path).cloned() else {
                return (
                    404,
                    "application/xml",
                    Vec::new(),
                    b"<Error><Code>NoSuchKey</Code></Error>".to_vec(),
                );
            };
            if let Some(range) = headers.get("range") {
                if let Some(spec) = range.strip_prefix("bytes=") {
                    if let Some((s, e)) = spec.split_once('-') {
                        let start: usize = s.parse().unwrap_or(0);
                        let end: usize = e
                            .parse()
                            .unwrap_or(data.len().saturating_sub(1))
                            .min(data.len().saturating_sub(1));
                        let slice = &data[start..=end];
                        st.r2_range_gets += 1;
                        st.r2_wire_bytes += slice.len() as u64;
                        st.pack_fetch_log
                            .entry(path.to_owned())
                            .or_default()
                            .push(Some((start, end + 1)));
                        let content_range = format!("bytes {start}-{end}/{}", data.len());
                        return (
                            206,
                            "application/octet-stream",
                            vec![("Content-Range", content_range)],
                            slice.to_vec(),
                        );
                    }
                }
            }
            st.r2_whole_gets += 1;
            st.r2_wire_bytes += data.len() as u64;
            st.pack_fetch_log
                .entry(path.to_owned())
                .or_default()
                .push(None);
            (200, "application/octet-stream", Vec::new(), data)
        }
        _ => (404, "text/plain", Vec::new(), Vec::new()),
    }
}

fn dispatch_do(
    target: &str,
    body: &[u8],
    state: &Arc<Mutex<ServerState>>,
) -> (u16, &'static str, Vec<(&'static str, String)>, Vec<u8>) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let v1_path = path.find("/v1/").map(|i| &path[i..]).unwrap_or(path);
    let body_str = std::str::from_utf8(body).unwrap_or("{}");
    let mut st = state.lock().unwrap();

    match v1_path {
        "/v1/init" => {
            st.initialized = true;
            st.binding_hex = json_str(body_str, "binding_key").unwrap_or_default();
            let b_bytes = hex_dec(&st.binding_hex);
            let cid = layerfs_history::identity::CatalogId::derive(&b_bytes).unwrap();
            st.catalog_id_hex = hex_enc(&cid.to_bytes());
            st.r2_prefix = json_str(body_str, "r2_prefix").unwrap_or_default();
            st.trace_salt_hex = json_str(body_str, "trace_salt").unwrap_or_else(|| "00".repeat(32));
            let resp = format!(
                r#"{{"ok":true,"catalog_id":"{}","incarnation":{},"head_seq":0}}"#,
                st.catalog_id_hex, st.incarnation
            );
            (200, "application/json", Vec::new(), resp.into_bytes())
        }
        "/v1/open" => {
            let resp = format!(
                r#"{{"ok":true,"binding_key":"{}","catalog_id":"{}","incarnation":{},"r2_prefix":"{}","schema_version":1,"head_seq":{},"snapshot_seq":0,"compacted_seq":0,"history_meta":{{"catalog_id":"{}","catalog_incarnation":{},"binding_key":"{}","identity_format":3,"schema_version":1,"next_history_serial":1,"schema_source":"cf","schema_definition":"1"}},"store_policy":{{"schema_version":1,"format_profile":1,"small_file_threshold_bytes":131072,"whole_file_delta_max_depth":16,"chunk_delta_max_depth":8,"metadata_delta_max_depth":8,"next_pack_id":{},"next_ordinal":{},"trace_salt":"{}"}}}}"#,
                st.binding_hex,
                st.catalog_id_hex,
                st.incarnation,
                st.r2_prefix,
                st.head_seq,
                st.catalog_id_hex,
                st.incarnation,
                st.binding_hex,
                st.next_pack_id,
                st.next_ordinal,
                st.trace_salt_hex
            );
            (200, "application/json", Vec::new(), resp.into_bytes())
        }
        "/v1/snapshot" => {
            let mut out = String::new();
            out.push_str("{\"type\":\"header\",\"snapshot_seq\":0,\"schema_version\":1}\n");
            out.push_str(&format!(
                "{{\"type\":\"row\",\"table\":\"store_policy\",\"row\":{{\"schema_version\":1,\"format_profile\":1,\"small_file_threshold_bytes\":131072,\"whole_file_delta_max_depth\":16,\"chunk_delta_max_depth\":8,\"metadata_delta_max_depth\":8,\"next_pack_id\":{},\"next_ordinal\":{},\"trace_salt\":\"{}\"}}}}\n",
                st.next_pack_id, st.next_ordinal, st.trace_salt_hex
            ));
            out.push_str(&format!(
                "{{\"type\":\"row\",\"table\":\"history_meta\",\"row\":{{\"catalog_id\":\"{}\",\"catalog_incarnation\":{},\"binding_key\":\"{}\",\"identity_format\":3,\"schema_version\":1,\"next_history_serial\":1,\"schema_source\":\"cf\",\"schema_definition\":\"1\"}}}}\n",
                st.catalog_id_hex, st.incarnation, st.binding_hex
            ));
            out.push_str("{\"type\":\"footer\",\"snapshot_seq\":0}\n");
            (200, "application/x-ndjson", Vec::new(), out.into_bytes())
        }
        "/v1/sync" => {
            let after: u64 = query
                .split('&')
                .find_map(|p| p.strip_prefix("after_seq="))
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            let entries: Vec<String> = st
                .changes
                .iter()
                .filter(|(seq, _, _)| *seq > after)
                .map(|(seq, kind, payload)| {
                    format!(
                        r#"{{"seq":{seq},"kind":"{kind}","payload":{payload},"created_ms":100}}"#
                    )
                })
                .collect();
            let resp = format!(
                r#"{{"head_seq":{},"incarnation":{},"snapshot_seq":0,"snapshot_key":null,"compacted_seq":0,"min_seq":1,"reset_required":false,"entries":[{}],"has_more":false}}"#,
                st.head_seq,
                st.incarnation,
                entries.join(",")
            );
            (200, "application/json", Vec::new(), resp.into_bytes())
        }
        "/v1/lease/heartbeat" => (
            200,
            "application/json",
            Vec::new(),
            br#"{"ok":true}"#.to_vec(),
        ),
        "/v1/lease/release" => (
            200,
            "application/json",
            Vec::new(),
            br#"{"ok":true,"released":true}"#.to_vec(),
        ),
        "/v1/reserve" => {
            let packs = json_int(body_str, "packs").unwrap_or(0);
            let ordinals = json_int(body_str, "ordinals").unwrap_or(0);
            let first_pack_id = st.next_pack_id;
            let first_ordinal = st.next_ordinal;
            st.next_pack_id += packs;
            st.next_ordinal += ordinals;
            let payload = format!(
                r#"{{"next_pack_id":{},"next_ordinal":{}}}"#,
                st.next_pack_id, st.next_ordinal
            );
            st.head_seq += 1;
            let seq = st.head_seq;
            st.changes
                .push((seq, "reserve".to_owned(), payload.clone()));
            let resp = format!(
                r#"{{"first_pack_id":{first_pack_id},"first_ordinal":{first_ordinal},"head_seq":{seq},"incarnation":{},"change_entries":[{{"seq":{seq},"kind":"reserve","payload":{payload},"created_ms":100}}]}}"#,
                st.incarnation
            );
            (200, "application/json", Vec::new(), resp.into_bytes())
        }
        "/v1/publish" => {
            st.head_seq += 1;
            let seq = st.head_seq;
            let mut payload = body_str.trim().to_owned();
            if payload.ends_with('}') {
                payload.pop();
                payload.push_str(r#","totals_delta":{"canonical":0,"stored":0,"metadata":0}}"#);
            }
            st.changes
                .push((seq, "publish".to_owned(), payload.clone()));
            let resp = format!(
                r#"{{"lost":[],"head_seq":{seq},"incarnation":{},"change_entries":[{{"seq":{seq},"kind":"publish","payload":{payload},"created_ms":100}}]}}"#,
                st.incarnation
            );
            (200, "application/json", Vec::new(), resp.into_bytes())
        }
        "/v1/history/op" => {
            let op = json_str(body_str, "op").unwrap_or_default();
            let (result_json, change_kind, payload_json) = match op.as_str() {
                "initialize_layerstack" => {
                    let stack = json_str(body_str, "stack").unwrap();
                    let name = json_str(body_str, "name").unwrap();
                    let scope = json_str(body_str, "scope").unwrap();
                    let profile = json_str(body_str, "profile").unwrap();
                    let root = json_str(body_str, "genesis_root").unwrap();
                    let logical = json_int(body_str, "logical").unwrap_or(0);
                    let stack_id = LayerStackId::from_slice(&hex_dec(&stack)).unwrap();
                    let root_oid = ObjectId::from_bytes(&hex_dec(&root)).unwrap();
                    let genesis = layerfs_history::LayerId::derive(stack_id, None, root_oid);
                    let gen_hex = hex_enc(genesis.as_slice());
                    let serial = st.next_serial;
                    st.next_serial += 1;
                    st.stacks.insert(
                        stack.clone(),
                        (
                            name.clone(),
                            scope.clone(),
                            profile.clone(),
                            gen_hex.clone(),
                            root.clone(),
                        ),
                    );
                    let rec = format!(
                        r#"{{"id":"{stack}","name":"{name}","scope":"{scope}","profile":"{profile}","head_layer":"{gen_hex}"}}"#
                    );
                    let p = format!(
                        r#"{{"layer_stack":{rec},"genesis_layer":{{"layer_id":"{gen_hex}","layer_stack_id":"{stack}","root_id":"{root}","logical":{logical},"history_serial":{serial}}}}}"#
                    );
                    (
                        format!(r#"{{"stack":{rec}}}"#),
                        Some("initialize_layerstack"),
                        p,
                    )
                }
                "fork" => {
                    let stack = json_str(body_str, "stack").unwrap();
                    let branch = json_str(body_str, "branch").unwrap();
                    let name = json_str(body_str, "name").unwrap();
                    let base =
                        json_str(body_str, "layer").unwrap_or_else(|| st.stacks[&stack].3.clone());
                    st.branches.insert(
                        branch.clone(),
                        (stack.clone(), name.clone(), base.clone(), None),
                    );
                    let s = &st.stacks[&stack];
                    let snap = format!(
                        r#"{{"branch":{{"id":"{branch}","stack":"{stack}","name":"{name}","base_layer":"{base}","head_commit":null,"forked_from":"{base}"}},"stack":{{"id":"{stack}","name":"{}","scope":"{}","profile":"{}","head_layer":"{}"}}}}"#,
                        s.0, s.1, s.2, s.3
                    );
                    (
                        format!(r#"{{"snapshot":{snap}}}"#),
                        Some("fork"),
                        format!(r#"{{"snapshot":{snap}}}"#),
                    )
                }
                _ => (r#"{"ok":true}"#.to_owned(), None, "{}".to_owned()),
            };
            let change_arr = if let Some(kind) = change_kind {
                st.head_seq += 1;
                let seq = st.head_seq;
                st.changes
                    .push((seq, kind.to_owned(), payload_json.clone()));
                format!(
                    r#"[{{"seq":{seq},"kind":"{kind}","payload":{payload_json},"created_ms":100}}]"#
                )
            } else {
                "[]".to_owned()
            };
            let resp = format!(
                r#"{{"op":"{op}","result":{result_json},"head_seq":{},"incarnation":{},"change_entries":{change_arr}}}"#,
                st.head_seq, st.incarnation
            );
            (200, "application/json", Vec::new(), resp.into_bytes())
        }
        "/v1/commit/fused" => {
            let attempt_hex = json_str(body_str, "attempt").unwrap_or_else(|| "00".repeat(16));
            let branch_hex = json_str(body_str, "branch").unwrap();
            let base_hex = json_str(body_str, "expected_base").unwrap();
            let root_hex = json_str(body_str, "candidate_root").unwrap();
            let stack_hex = st.branches.get(&branch_hex).unwrap().0.clone();
            let serial = st.next_serial;
            st.next_serial += 1;
            let branch_id = BranchId::from_slice(&hex_dec(&branch_hex)).unwrap();
            let root = ObjectId::from_bytes(&hex_dec(&root_hex)).unwrap();
            let base = layerfs_history::LayerId::from_slice(&hex_dec(&base_hex)).unwrap();
            let attempt = CommitAttempt::from_slice(&hex_dec(&attempt_hex)).unwrap();
            let meta = CommitMeta {
                branch: Some(branch_id),
                via: CommitVia::Workspace,
                message: Some("bench".to_owned()),
                merged_from: None,
                time_ms: 100,
                statistics: CommitStatistics::default(),
                lww: Vec::new(),
                lww_truncated: false,
                units: Vec::new(),
                displaced: None,
                attempt: Some(attempt),
                caller: Some("bench".to_owned()),
            };
            let cid = layerfs_history::CommitId::derive(root, None, base, None, &meta);
            let cid_hex = hex_enc(cid.as_slice());
            st.attempts.insert(attempt_hex.clone(), cid_hex.clone());
            if let Some(b) = st.branches.get_mut(&branch_hex) {
                b.3 = Some(cid_hex.clone());
            }
            let commit_json = format!(
                r#"{{"commit_id":"{cid_hex}","layer_stack_id":"{stack_hex}","root_id":"{root_hex}","parent_commit_id":null,"base_layer_id":"{base_hex}","second_parent_id":null,"branch_id":"{branch_hex}","via":1,"message":"bench","merged_from_id":null,"created_ms":100,"logical":0,"new_canonical":0,"new_stored":0,"new_metadata":0,"lww_b64":"","displaced_id":null,"attempt":"{attempt_hex}","history_serial":{serial},"caller":"bench"}}"#
            );
            st.head_seq += 1;
            let seq = st.head_seq;
            let payload = format!(
                r#"{{"publication":null,"binding_hint_blocks":[],"commit":{commit_json},"commit_lineage":{{"commit_id":"{cid_hex}","run":"{cid_hex}","depth":1,"newest":{serial},"merged":null}},"branch_advance":{{"branch_id":"{branch_hex}","head_commit_id":"{cid_hex}"}}}}"#
            );
            st.changes
                .push((seq, "commit_fused".to_owned(), payload.clone()));
            let resp = format!(
                r#"{{"outcome":"committed","commit_id":"{cid_hex}","history_serial":{serial},"displaced_id":null,"created_ms":100,"head_seq":{seq},"incarnation":{},"change_entries":[{{"seq":{seq},"kind":"commit_fused","payload":{payload},"created_ms":100}}]}}"#,
                st.incarnation
            );
            (200, "application/json", Vec::new(), resp.into_bytes())
        }
        _ => (
            404,
            "application/json",
            Vec::new(),
            br#"{"error":{"code":"not_found"}}"#.to_vec(),
        ),
    }
}

fn json_str(src: &str, key: &str) -> Option<String> {
    let pat = format!(r#""{key}":"#);
    let idx = src.find(&pat)? + pat.len();
    let rest = src[idx..].trim_start();
    let after_q = rest.strip_prefix('"')?;
    let end = after_q.find('"')?;
    Some(after_q[..end].to_owned())
}

fn json_int(src: &str, key: &str) -> Option<i64> {
    let pat = format!(r#""{key}":"#);
    let idx = src.find(&pat)? + pat.len();
    let rest = src[idx..].trim_start();
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '-')
        .unwrap_or(rest.len());
    rest[..end].parse().ok()
}

fn hex_enc(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn hex_dec(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}

#[derive(Default)]
struct Emitted(Vec<FinalizedObject>);
impl FinalizedConsumer for Emitted {
    fn accept(&mut self, object: FinalizedObject) -> ContentResult<()> {
        self.0.push(object);
        Ok(())
    }
}

fn pseudo_payload(seed: u64, len: usize) -> Vec<u8> {
    let mut s = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        // Mix compressible & random blocks so zstd/pack framing mirrors realistic source/data files.
        out.push(if i % 4 == 0 {
            (i & 0xff) as u8
        } else {
            s as u8
        });
    }
    out
}

fn make_selection(
    srv: &MockServers,
    cache_dir: &Path,
    prefetch_packs: usize,
    read_policy: CloudflareReadPolicy,
) -> CloudflareSelection {
    let mut sel = CloudflareSelection::new(
        &srv.worker_url,
        "bench-store",
        "bench-token",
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
    sel.prefetch_max_packs = prefetch_packs;
    sel.enable_read_metrics = true;
    sel.read_policy = read_policy;
    sel
}

struct BuiltFixture {
    _srv: MockServers,
    _seed_dir: TempDir,
    cfg: HistoryCatalogConfig,
    small_files: Vec<(ObjectId, [u8; 32], usize)>,
    large_file: Option<(ObjectId, [u8; 32], usize)>,
    meta_roots: Vec<(ObjectId, [u8; 32], usize)>,
}

fn sha256_of(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn build_fixture(
    label: &str,
    small_count: usize,
    small_size: usize,
    large_size: Option<usize>,
    r2_delay: Duration,
) -> BuiltFixture {
    let srv = MockServers::start(r2_delay);
    let seed_dir = TempDir::new(&format!("seed-{label}"));
    let sel = make_selection(&srv, seed_dir.path(), 0, CloudflareReadPolicy::Legacy);
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: format!("bench-binding-{label}").into_bytes(),
        cursor_key: [0x44; 32],
    };
    let handles = CloudflareHandles::create(&sel, StoragePolicy::frozen_default(), &cfg).unwrap();
    let storage = Storage::new(handles.storage.clone()).unwrap();
    let policy = ConstructionPolicy::frozen_default();
    let caps = policy.capacities();

    let mut small_files = Vec::with_capacity(small_count);
    let mut meta_roots = Vec::new();

    // Save small files in waves of 512 so packs mirror real multi-pack projects.
    let save = storage.begin_save().unwrap();
    for i in 0..small_count {
        let data = pseudo_payload(i as u64 + 1, small_size);
        let digest = sha256_of(&data);
        let mut emitted = Emitted::default();
        let constructed = layerfs_telemetry::timer::Timing::disabled("bench", |scope| {
            construct_bytes(policy, &caps, &data, &mut emitted, scope.child("c"))
        })
        .0
        .unwrap();
        for obj in emitted.0 {
            save.accept(obj).unwrap();
        }
        small_files.push((constructed.root, digest, data.len()));
    }

    let large_file = if let Some(lsize) = large_size {
        let ldata = pseudo_payload(9_999_999, lsize);
        let lhash = sha256_of(&ldata);
        let mut emitted = Emitted::default();
        let constructed = layerfs_telemetry::timer::Timing::disabled("bench", |scope| {
            construct_bytes(policy, &caps, &ldata, &mut emitted, scope.child("c"))
        })
        .0
        .unwrap();
        for obj in emitted.0 {
            save.accept(obj).unwrap();
        }
        Some((constructed.root, lhash, ldata.len()))
    } else {
        None
    };

    save.finish().unwrap();

    // Add 16 DirectoryLeaf metadata packs (one save per pack so domain=0 prefetch is active).
    use layerfs_content::filesystem::tree::directory::{encode_directory_page, DirectoryPage};
    use layerfs_content::PathName;
    let meta_pack_count = if small_count >= 1000 { 16 } else { 2 };
    for m in 0..meta_pack_count {
        let msave = storage.begin_save().unwrap();
        let mut entries = Vec::new();
        for k in 0..200usize {
            let idx = (m * 200 + k) % small_files.len().max(1);
            entries.push((
                PathName::new(&format!("dir_{m:02}_file_{k:03}.txt")).unwrap(),
                (idx as u64) + 2,
            ));
        }
        let encoded = encode_directory_page(&DirectoryPage::Leaf { entries }).unwrap();
        let expected_len = encoded.len();
        let mhash = sha256_of(&encoded);
        let obj =
            FinalizedObject::new(layerfs_content::ObjectRole::DirectoryLeaf, encoded).unwrap();
        let oid = obj.id();
        msave.accept(obj).unwrap();
        msave.finish().unwrap();
        meta_roots.push((oid, mhash, expected_len));
    }

    // Register a stack & commit root so PrefetchHandle sees head roots.
    let root_obj = meta_roots[0].0;
    let next_root_obj = meta_roots[1].0;
    let mut stack_bytes = [0x11; 17];
    stack_bytes[0] = 0x31;
    let stack_id = LayerStackId::from_bytes(stack_bytes).unwrap();
    let profile = ObjectId::for_bytes(b"bench-profile");
    let scope = ObjectId::for_bytes(b"bench-scope");
    let stack = handles
        .history
        .initialize_layerstack(&StackInitialization {
            stack: stack_id,
            name: HistoryName::new("main").unwrap(),
            scope,
            profile,
            genesis_root: root_obj,
            logical: 10,
        })
        .unwrap();
    let br_name = HistoryName::new("main").unwrap();
    let br_id = BranchId::named(stack_id, &br_name);
    handles
        .history
        .fork(&ForkRequest {
            stack: stack_id,
            branch: br_id,
            name: br_name,
            source: ForkSource::Layer(stack.head_layer),
        })
        .unwrap();
    let committer = handles.history.committer();
    let req = CommitRequest {
        branch: br_id,
        expected_head: None,
        expected_base: stack.head_layer,
        expected_root: root_obj,
        candidate_root: next_root_obj,
        profile,
        scope,
        second_parent: None,
        required_head: Some(NodeId::Layer(stack.head_layer)),
        force: false,
        meta: CommitMeta {
            branch: Some(br_id),
            via: CommitVia::Workspace,
            message: Some("bench".to_owned()),
            caller: Some("bench".to_owned()),
            merged_from: None,
            displaced: None,
            attempt: Some(CommitAttempt::from_slice(&[0xaa; 16]).unwrap()),
            lww: Default::default(),
            lww_truncated: false,
            units: Default::default(),
            statistics: CommitStatistics::default(),
            time_ms: 100,
        },
    };
    let _ = committer.commit(None, stack_id, &req, &[]).unwrap();

    handles.close();
    BuiltFixture {
        _srv: srv,
        _seed_dir: seed_dir,
        cfg,
        small_files,
        large_file,
        meta_roots,
    }
}

fn dir_size_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    if let Ok(entries) = std::fs::read_dir(path) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                total += dir_size_bytes(&p);
            } else if let Ok(m) = e.metadata() {
                total += m.len();
            }
        }
    }
    total
}

fn current_rss_kib() -> u64 {
    #[cfg(target_os = "macos")]
    {
        if let Ok(out) = std::process::Command::new("ps")
            .args(["-o", "rss=", "-p", &std::process::id().to_string()])
            .output()
        {
            if let Ok(s) = std::str::from_utf8(&out.stdout) {
                if let Ok(v) = s.trim().parse::<u64>() {
                    return v;
                }
            }
        }
        0
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = std::fs::read_to_string("/proc/self/status") {
            for line in s.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(val) = rest.split_whitespace().next() {
                        if let Ok(v) = val.parse::<u64>() {
                            return v;
                        }
                    }
                }
            }
        }
        0
    }
}

#[derive(Clone, Debug)]
struct SampleResult {
    first_read_ms: f64,
    total_ms: f64,
    used_bytes: u64,
    wire_bytes: u64,
    whole_gets: usize,
    range_gets: usize,
    dup_packs: usize,
    dup_overlap_bytes: u64,
    peak_active_r2: usize,
    disk_cache_bytes: u64,
    rss_kib: u64,
    metrics: CloudflareReadMetrics,
}

fn run_workload_sample(
    fixture: &BuiltFixture,
    workload: &str,
    prefetch_packs: usize,
    read_policy: CloudflareReadPolicy,
) -> SampleResult {
    fixture._srv.state.lock().unwrap().reset_counters();
    let dir = TempDir::new(&format!("run-{workload}-pf{prefetch_packs}"));
    let sel = make_selection(&fixture._srv, dir.path(), prefetch_packs, read_policy);

    let t_start = Instant::now();
    let handles =
        CloudflareHandles::open_read_only(&sel, &fixture.cfg.binding_key, fixture.cfg.cursor_key)
            .unwrap();
    let storage = Storage::new(handles.storage.clone()).unwrap();
    let mut kept = KeptReads::new();
    let mut first_read_ms = None;
    let mut used_bytes = 0u64;

    match workload {
        "project_1k" => {
            // Read metadata roots first (simulating directory walk), then 1000 small files in batches of 32, then 4 MiB file.
            let m_ids: Vec<ObjectId> = fixture.meta_roots.iter().map(|x| x.0).collect();
            let m_vals = storage.read_kept(&mut kept, &m_ids, usize::MAX).unwrap();
            first_read_ms.get_or_insert_with(|| t_start.elapsed().as_secs_f64() * 1e3);
            for ((_, expected_hash, expected_len), bytes) in fixture.meta_roots.iter().zip(m_vals) {
                assert_eq!(bytes.len(), *expected_len);
                assert_eq!(sha256_of(&bytes), *expected_hash);
                used_bytes += bytes.len() as u64;
            }
            for chunk in fixture.small_files.chunks(32) {
                let ids: Vec<ObjectId> = chunk.iter().map(|x| x.0).collect();
                let vals = storage.read_kept(&mut kept, &ids, usize::MAX).unwrap();
                for ((_, expected_hash, expected_len), canonical) in chunk.iter().zip(vals) {
                    let payload = layerfs_content::whole_file_payload(&canonical)
                        .unwrap()
                        .unwrap();
                    assert_eq!(payload.len(), *expected_len);
                    assert_eq!(sha256_of(payload), *expected_hash);
                    used_bytes += payload.len() as u64;
                }
            }
            if let Some((lroot, lhash, llen)) = fixture.large_file {
                let reader = storage.reader().unwrap();
                let mut buf = Vec::with_capacity(llen);
                layerfs_telemetry::timer::Timing::disabled("bench", |scope| {
                    read_all(&reader, lroot, &mut buf, scope.child("r"))
                })
                .0
                .unwrap();
                assert_eq!(buf.len(), llen);
                assert_eq!(sha256_of(&buf), lhash);
                used_bytes += buf.len() as u64;
            }
        }
        "full_10k" => {
            // Read 10,000 files in FUSE-style batches of 16 across interleaved stride to simulate directory/pack churn past 2 MiB KeptReads.
            for chunk in fixture.small_files.chunks(16) {
                let ids: Vec<ObjectId> = chunk.iter().map(|x| x.0).collect();
                let vals = storage.read_each_kept(&mut kept, &ids).unwrap();
                first_read_ms.get_or_insert_with(|| t_start.elapsed().as_secs_f64() * 1e3);
                for ((_, expected_hash, expected_len), res) in chunk.iter().zip(vals) {
                    let canonical = res.unwrap();
                    let payload = layerfs_content::whole_file_payload(&canonical)
                        .unwrap()
                        .unwrap();
                    assert_eq!(payload.len(), *expected_len);
                    assert_eq!(sha256_of(payload), *expected_hash);
                    used_bytes += payload.len() as u64;
                }
            }
        }
        "sparse_random" => {
            // Read 16 spaced files scattered across the 10k-file store one at a time.
            let step = (fixture.small_files.len() / 16).max(1);
            for i in 0..16 {
                let idx = (i * step + 7) % fixture.small_files.len();
                let (oid, expected_hash, expected_len) = fixture.small_files[idx];
                let vals = storage.read_kept(&mut kept, &[oid], usize::MAX).unwrap();
                first_read_ms.get_or_insert_with(|| t_start.elapsed().as_secs_f64() * 1e3);
                let payload = layerfs_content::whole_file_payload(&vals[0])
                    .unwrap()
                    .unwrap();
                assert_eq!(payload.len(), expected_len);
                assert_eq!(sha256_of(payload), expected_hash);
                used_bytes += payload.len() as u64;
            }
        }
        "large_seq" => {
            let (lroot, lhash, llen) = fixture.large_file.unwrap();
            let reader = storage.reader().unwrap();
            let mut buf = Vec::with_capacity(llen);
            let canonical_root =
                layerfs_content::AuthenticatedObjects::read_canonical(&reader, lroot).unwrap();
            first_read_ms.get_or_insert_with(|| t_start.elapsed().as_secs_f64() * 1e3);
            let _ = canonical_root;
            layerfs_telemetry::timer::Timing::disabled("bench", |scope| {
                read_all(&reader, lroot, &mut buf, scope.child("r"))
            })
            .0
            .unwrap();
            assert_eq!(buf.len(), llen);
            assert_eq!(sha256_of(&buf), lhash);
            used_bytes += buf.len() as u64;
        }
        _ => panic!("unknown workload {workload}"),
    }

    let total_ms = t_start.elapsed().as_secs_f64() * 1e3;
    let disk_cache_bytes = dir_size_bytes(dir.path());
    let rss_kib = current_rss_kib();
    let metrics = handles.storage.read_metrics();
    handles.close();

    let st = fixture._srv.state.lock().unwrap();
    let (dup_packs, dup_overlap_bytes) = st.duplicate_stats();
    SampleResult {
        first_read_ms: first_read_ms.unwrap_or(total_ms),
        total_ms,
        used_bytes,
        wire_bytes: st.r2_wire_bytes,
        whole_gets: st.r2_whole_gets,
        range_gets: st.r2_range_gets,
        dup_packs,
        dup_overlap_bytes,
        peak_active_r2: st.peak_active_r2,
        disk_cache_bytes,
        rss_kib,
        metrics,
    }
}

fn percentile(vals: &[f64], p: f64) -> f64 {
    let mut s = vals.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let idx = ((s.len() as f64) * p).ceil().max(1.0) as usize - 1;
    s[idx.min(s.len() - 1)]
}

fn main() {
    let rtt_ms: u64 = std::env::var("RTT_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(15);
    let samples: usize = std::env::var("SAMPLES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3);
    let r2_delay = Duration::from_millis(rtt_ms);

    println!(
        "=== LayerFS Cloudflare Read/Prefetch Benchmark (RTT={rtt_ms}ms, samples={samples}) ==="
    );

    let f_1k = build_fixture("1k", 1_000, 1_024, Some(4 * 1024 * 1024), r2_delay);
    let f_10k = build_fixture("10k", 10_000, 1_024, None, r2_delay);
    let f_large = build_fixture("large", 8, 1_024, Some(8 * 1024 * 1024), r2_delay);

    let cases: Vec<(&str, &BuiltFixture, usize, CloudflareReadPolicy, &str)> = vec![
        (
            "project_1k",
            &f_1k,
            64,
            CloudflareReadPolicy::Legacy,
            "legacy_pf_on",
        ),
        (
            "project_1k",
            &f_1k,
            0,
            CloudflareReadPolicy::Legacy,
            "legacy_pf_off",
        ),
        (
            "project_1k",
            &f_1k,
            64,
            CloudflareReadPolicy::Coordinated,
            "coord_pf_on",
        ),
        (
            "project_1k",
            &f_1k,
            0,
            CloudflareReadPolicy::Coordinated,
            "coord_pf_off",
        ),
        (
            "full_10k",
            &f_10k,
            64,
            CloudflareReadPolicy::Legacy,
            "legacy_pf_on",
        ),
        (
            "full_10k",
            &f_10k,
            0,
            CloudflareReadPolicy::Legacy,
            "legacy_pf_off",
        ),
        (
            "full_10k",
            &f_10k,
            64,
            CloudflareReadPolicy::Coordinated,
            "coord_pf_on",
        ),
        (
            "full_10k",
            &f_10k,
            0,
            CloudflareReadPolicy::Coordinated,
            "coord_pf_off",
        ),
        (
            "sparse_random",
            &f_10k,
            64,
            CloudflareReadPolicy::Legacy,
            "legacy_pf_on",
        ),
        (
            "sparse_random",
            &f_10k,
            0,
            CloudflareReadPolicy::Legacy,
            "legacy_pf_off",
        ),
        (
            "sparse_random",
            &f_10k,
            64,
            CloudflareReadPolicy::Coordinated,
            "coord_pf_on",
        ),
        (
            "sparse_random",
            &f_10k,
            0,
            CloudflareReadPolicy::Coordinated,
            "coord_pf_off",
        ),
        (
            "large_seq",
            &f_large,
            64,
            CloudflareReadPolicy::Legacy,
            "legacy_pf_on",
        ),
        (
            "large_seq",
            &f_large,
            0,
            CloudflareReadPolicy::Legacy,
            "legacy_pf_off",
        ),
        (
            "large_seq",
            &f_large,
            64,
            CloudflareReadPolicy::Coordinated,
            "coord_pf_on",
        ),
        (
            "large_seq",
            &f_large,
            0,
            CloudflareReadPolicy::Coordinated,
            "coord_pf_off",
        ),
    ];

    for (workload, fixture, pf, policy, arm) in cases {
        let mut results = Vec::with_capacity(samples);
        for _ in 0..samples {
            results.push(run_workload_sample(fixture, workload, pf, policy));
        }
        let first_vals: Vec<f64> = results.iter().map(|r| r.first_read_ms).collect();
        let total_vals: Vec<f64> = results.iter().map(|r| r.total_ms).collect();
        let last = results.last().unwrap();
        let amp = if last.used_bytes > 0 {
            last.wire_bytes as f64 / last.used_bytes as f64
        } else {
            0.0
        };
        println!(
            "[{workload:<13} | {arm:<13}] first_p50={:>6.1}ms p95={:>6.1}ms total_p50={:>6.1}ms p95={:>6.1}ms | r2={:>3} (w={:>2} r={:>3}) | wire={:>8}B used={:>8}B amp={:.2}x | dup_p={:>2} dup_b={:>6}B | coal={}/{} prom={} | bg_pf={} ({}B used={}B) | disk={}B rss={}KiB peak_r2={}",
            percentile(&first_vals, 0.50),
            percentile(&first_vals, 0.95),
            percentile(&total_vals, 0.50),
            percentile(&total_vals, 0.95),
            last.whole_gets + last.range_gets,
            last.whole_gets,
            last.range_gets,
            last.wire_bytes,
            last.used_bytes,
            amp,
            last.dup_packs,
            last.dup_overlap_bytes,
            last.metrics.fg_coalesced_hits,
            last.metrics.fg_coalesced_waits,
            last.metrics.fg_range_to_whole_promotions,
            last.metrics.bg_prefetch_requests,
            last.metrics.bg_prefetch_bytes,
            last.metrics.prefetched_bytes_used,
            last.disk_cache_bytes,
            last.rss_kib,
            last.peak_active_r2,
        );
        let _ = std::io::stdout().flush();
    }
}
