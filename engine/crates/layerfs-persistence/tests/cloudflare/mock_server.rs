//! Minimal in-process HTTP/1.1 mock R2 + DO server for Cloudflare integration tests.
use layerfs_history::identity::{CatalogId, CommitId, LayerId};
use layerfs_history::records::CommitMeta;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

#[derive(Default)]
pub struct MockState {
    pub initialized: bool,
    pub incarnation: i64,
    pub binding_hex: String,
    pub catalog_id_hex: String,
    pub r2_prefix: String,
    pub trace_salt_hex: String,
    pub small_floor: i64,
    pub whole_depth: i64,
    pub chunk_depth: i64,
    pub meta_depth: i64,
    pub next_pack_id: i64,
    pub next_ordinal: i64,
    pub next_serial: i64,
    pub head_seq: u64,
    pub snapshot_seq: u64,
    pub compacted_seq: u64,
    pub changes: Vec<(u64, String, String)>, // (seq, kind, payload_json)
    pub r2_objects: BTreeMap<String, Vec<u8>>,
    pub stacks: BTreeMap<String, (String, String, String, String, String)>, // id -> (name, scope, profile, head_layer, root)
    pub layers: BTreeMap<String, (String, String)>,                         // id -> (stack, root)
    pub commits: BTreeMap<String, (String, String, String, Option<String>)>, // id -> (stack, root, base_layer, parent)
    pub branches: BTreeMap<String, (String, String, String, Option<String>)>, // id -> (stack, name, base, head)
    pub scope_alloc: BTreeMap<String, i64>,
    pub lane_token: Option<String>,
    pub force_next_fused_race: bool,
    pub force_next_fused_missing_branch: bool,
    pub force_next_fused_root_mismatch: bool,
    pub force_next_sync_compacted: bool,
    pub publish_calls: usize,
    pub lease_heartbeats: usize,
    pub lease_releases: usize,
    pub r2_gets: usize,
    pub r2_started_gets: usize,
    pub r2_range_gets: usize,
    pub r2_puts: usize,
    pub do_requests: usize,
    pub r2_delay: std::time::Duration,
}

pub struct MockServers {
    pub worker_url: String,
    pub r2_endpoint: String,
    pub state: Arc<Mutex<MockState>>,
    stop: Arc<AtomicBool>,
    do_addr: SocketAddr,
    r2_addr: SocketAddr,
    threads: Vec<JoinHandle<()>>,
}

impl MockServers {
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(MockState {
            incarnation: 1,
            next_pack_id: 1,
            next_ordinal: 1,
            next_serial: 1,
            small_floor: 131_072,
            whole_depth: 16,
            chunk_depth: 16,
            meta_depth: 8,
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
    state: Arc<Mutex<MockState>>,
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
                    std::thread::sleep(std::time::Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    })
}

fn handle_conn(
    mut stream: TcpStream,
    state: Arc<Mutex<MockState>>,
    stop: Arc<AtomicBool>,
    is_do: bool,
) {
    let _ = stream.set_nonblocking(false);
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    while !stop.load(Ordering::Acquire) {
        let mut req_line = String::new();
        match reader.read_line(&mut req_line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        if stop.load(Ordering::Acquire) {
            return;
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

        if !is_do {
            if method == "GET" {
                state.lock().unwrap().r2_started_gets += 1;
            }
            let delay = state.lock().unwrap().r2_delay;
            if !delay.is_zero() {
                std::thread::sleep(delay);
            }
        }
        let (status, ctype, extra_hdrs, resp_bytes) = if is_do {
            dispatch_do(method, target, &body, &state)
        } else {
            dispatch_r2(method, target, &headers, &body, &state)
        };
        let mut head = format!(
            "HTTP/1.1 {status} OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n",
            resp_bytes.len()
        );
        for (k, v) in extra_hdrs {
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
    state: &Arc<Mutex<MockState>>,
) -> (u16, &'static str, Vec<(&'static str, String)>, Vec<u8>) {
    let path = target.split('?').next().unwrap_or(target);
    let mut st = state.lock().unwrap();
    match method {
        "PUT" => {
            st.r2_puts += 1;
            st.r2_objects.insert(path.to_owned(), body.to_vec());
            (200, "application/octet-stream", vec![], Vec::new())
        }
        "GET" => {
            st.r2_gets += 1;
            let Some(data) = st.r2_objects.get(path).cloned() else {
                return (
                    404,
                    "application/xml",
                    vec![],
                    b"<Error><Code>NoSuchKey</Code></Error>".to_vec(),
                );
            };
            if let Some(range) = headers.get("range") {
                if let Some(spec) = range.strip_prefix("bytes=") {
                    if let Some((s, e)) = spec.split_once('-') {
                        st.r2_range_gets += 1;
                        let start: usize = s.parse().unwrap_or(0);
                        let end: usize = e
                            .parse()
                            .unwrap_or(data.len().saturating_sub(1))
                            .min(data.len() - 1);
                        let slice = &data[start..=end];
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
            (200, "application/octet-stream", vec![], data)
        }
        _ => (404, "text/plain", vec![], Vec::new()),
    }
}

fn dispatch_do(
    method: &str,
    target: &str,
    body: &[u8],
    state: &Arc<Mutex<MockState>>,
) -> (u16, &'static str, Vec<(&'static str, String)>, Vec<u8>) {
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    let v1_path = path.find("/v1/").map(|i| &path[i..]).unwrap_or(path);
    let body_str = std::str::from_utf8(body).unwrap_or("{}");
    let mut st = state.lock().unwrap();
    st.do_requests += 1;

    match (method, v1_path) {
        ("POST", "/v1/init") => {
            st.initialized = true;
            st.binding_hex = json_str(body_str, "binding_key").unwrap_or_default();
            let b_bytes = hex_dec(&st.binding_hex);
            let cid = CatalogId::derive(&b_bytes).unwrap();
            st.catalog_id_hex = hex_enc(&cid.to_bytes());
            st.r2_prefix = json_str(body_str, "r2_prefix").unwrap_or_default();
            st.trace_salt_hex = json_str(body_str, "trace_salt").unwrap_or_else(|| "00".repeat(32));
            let resp = format!(
                r#"{{"ok":true,"catalog_id":"{}","incarnation":{},"head_seq":0}}"#,
                st.catalog_id_hex, st.incarnation
            );
            (200, "application/json", vec![], resp.into_bytes())
        }
        ("POST", "/v1/open") => {
            if !st.initialized {
                return (
                    404,
                    "application/json",
                    vec![],
                    br#"{"error":{"code":"not_found","message":"uninitialized"},"uninitialized":true}"#.to_vec(),
                );
            }
            let resp = format!(
                r#"{{"ok":true,"binding_key":"{}","catalog_id":"{}","incarnation":{},"r2_prefix":"{}","schema_version":1,"head_seq":{},"snapshot_seq":{},"compacted_seq":{},"history_meta":{{"catalog_id":"{}","catalog_incarnation":{},"binding_key":"{}","identity_format":3,"schema_version":1,"next_history_serial":{},"schema_source":"cf","schema_definition":"1"}},"store_policy":{{"schema_version":1,"format_profile":1,"small_file_threshold_bytes":{},"whole_file_delta_max_depth":{},"chunk_delta_max_depth":{},"metadata_delta_max_depth":{},"next_pack_id":{},"next_ordinal":{},"trace_salt":"{}"}}}}"#,
                st.binding_hex,
                st.catalog_id_hex,
                st.incarnation,
                st.r2_prefix,
                st.head_seq,
                st.snapshot_seq,
                st.compacted_seq,
                st.catalog_id_hex,
                st.incarnation,
                st.binding_hex,
                st.next_serial,
                st.small_floor,
                st.whole_depth,
                st.chunk_depth,
                st.meta_depth,
                st.next_pack_id,
                st.next_ordinal,
                st.trace_salt_hex,
            );
            (200, "application/json", vec![], resp.into_bytes())
        }
        ("GET", "/v1/snapshot") => {
            let mut out = String::new();
            out.push_str(&format!(
                "{{\"type\":\"header\",\"snapshot_seq\":{},\"schema_version\":1}}\n",
                st.snapshot_seq
            ));
            out.push_str(&format!(
                "{{\"type\":\"row\",\"table\":\"store_policy\",\"row\":{{\"schema_version\":1,\"format_profile\":1,\"small_file_threshold_bytes\":{},\"whole_file_delta_max_depth\":{},\"chunk_delta_max_depth\":{},\"metadata_delta_max_depth\":{},\"next_pack_id\":{},\"next_ordinal\":{},\"trace_salt\":\"{}\"}}}}\n",
                st.small_floor, st.whole_depth, st.chunk_depth, st.meta_depth, st.next_pack_id, st.next_ordinal, st.trace_salt_hex
            ));
            out.push_str(&format!(
                "{{\"type\":\"row\",\"table\":\"history_meta\",\"row\":{{\"catalog_id\":\"{}\",\"catalog_incarnation\":{},\"binding_key\":\"{}\",\"identity_format\":3,\"schema_version\":1,\"next_history_serial\":{},\"schema_source\":\"cf\",\"schema_definition\":\"1\"}}}}\n",
                st.catalog_id_hex, st.incarnation, st.binding_hex, st.next_serial
            ));
            out.push_str(&format!(
                "{{\"type\":\"footer\",\"snapshot_seq\":{}}}\n",
                st.snapshot_seq
            ));
            (200, "application/x-ndjson", vec![], out.into_bytes())
        }
        ("GET", "/v1/sync") => {
            if st.force_next_sync_compacted {
                st.force_next_sync_compacted = false;
                let resp = format!(
                    r#"{{"head_seq":{},"incarnation":{},"snapshot_seq":{},"snapshot_key":null,"compacted_seq":{},"min_seq":{},"reset_required":true,"entries":[],"has_more":false}}"#,
                    st.head_seq,
                    st.incarnation,
                    st.snapshot_seq,
                    st.compacted_seq,
                    st.compacted_seq + 1
                );
                return (200, "application/json", vec![], resp.into_bytes());
            }
            let after: u64 = query
                .split('&')
                .find_map(|p| p.strip_prefix("after_seq="))
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
            let items: Vec<String> = st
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
                r#"{{"head_seq":{},"incarnation":{},"snapshot_seq":{},"snapshot_key":null,"compacted_seq":{},"min_seq":{},"reset_required":false,"entries":[{}],"has_more":false}}"#,
                st.head_seq,
                st.incarnation,
                st.snapshot_seq,
                st.compacted_seq,
                st.compacted_seq + 1,
                items.join(",")
            );
            (200, "application/json", vec![], resp.into_bytes())
        }
        ("POST", "/v1/reserve") => {
            let packs = json_int(body_str, "packs").unwrap_or(0);
            let ordinals = json_int(body_str, "ordinals").unwrap_or(0);
            let first_pack = st.next_pack_id;
            let first_ord = st.next_ordinal;
            st.next_pack_id += packs;
            st.next_ordinal += ordinals;
            st.head_seq += 1;
            let seq = st.head_seq;
            let payload = format!(
                r#"{{"next_pack_id":{},"next_ordinal":{}}}"#,
                st.next_pack_id, st.next_ordinal
            );
            st.changes
                .push((seq, "reserve".to_owned(), payload.clone()));
            let resp = format!(
                r#"{{"first_pack_id":{first_pack},"first_ordinal":{first_ord},"head_seq":{seq},"incarnation":{},"change_entries":[{{"seq":{seq},"kind":"reserve","payload":{payload},"created_ms":100}}]}}"#,
                st.incarnation
            );
            (200, "application/json", vec![], resp.into_bytes())
        }
        ("POST", "/v1/publish") => {
            if count_publish_rows(body_str) > 1024 {
                return (
                    400,
                    "application/json",
                    vec![],
                    br#"{"error":{"code":"malformed","message":"publication exceeds 1024 rows"}}"#
                        .to_vec(),
                );
            }
            st.publish_calls += 1;
            st.head_seq += 1;
            let seq = st.head_seq;
            let payload = build_publish_change_payload(body_str);
            st.changes
                .push((seq, "publish".to_owned(), payload.clone()));
            let resp = format!(
                r#"{{"lost":[],"head_seq":{seq},"incarnation":{},"change_entries":[{{"seq":{seq},"kind":"publish","payload":{payload},"created_ms":100}}]}}"#,
                st.incarnation
            );
            (200, "application/json", vec![], resp.into_bytes())
        }
        ("POST", "/v1/lane/hold") => {
            let tok = format!("lane-{}", st.do_requests);
            st.lane_token = Some(tok.clone());
            let resp = format!(
                r#"{{"owner_token":"{tok}","expires_ms":9999999999,"unmoved":true,"head_seq":{},"incarnation":{},"change_entries":[]}}"#,
                st.head_seq, st.incarnation
            );
            (200, "application/json", vec![], resp.into_bytes())
        }
        ("POST", "/v1/lane/pass") => {
            st.lane_token = None;
            let resp = format!(
                r#"{{"ok":true,"released":true,"head_seq":{},"incarnation":{},"change_entries":[]}}"#,
                st.head_seq, st.incarnation
            );
            (200, "application/json", vec![], resp.into_bytes())
        }
        ("POST", "/v1/commit/fused") => {
            if st.force_next_fused_missing_branch {
                st.force_next_fused_missing_branch = false;
                let resp = format!(
                    r#"{{"outcome":"conflict","reason":"missing_branch","head_seq":{},"incarnation":{},"change_entries":[]}}"#,
                    st.head_seq, st.incarnation
                );
                return (404, "application/json", vec![], resp.into_bytes());
            }
            if st.force_next_fused_root_mismatch {
                st.force_next_fused_root_mismatch = false;
                let resp = format!(
                    r#"{{"outcome":"conflict","reason":"expected_root_mismatch","head_seq":{},"incarnation":{},"change_entries":[]}}"#,
                    st.head_seq, st.incarnation
                );
                return (409, "application/json", vec![], resp.into_bytes());
            }
            if st.force_next_fused_race {
                st.force_next_fused_race = false;
                let resp = format!(
                    r#"{{"outcome":"race","reason":"precondition","head_seq":{},"incarnation":{},"change_entries":[]}}"#,
                    st.head_seq, st.incarnation
                );
                return (409, "application/json", vec![], resp.into_bytes());
            }
            let branch_hex = json_str(body_str, "branch").unwrap();
            let base_hex = json_str(body_str, "expected_base").unwrap();
            let root_hex = json_str(body_str, "candidate_root").unwrap();
            let parent_hex = json_str(body_str, "expected_head");
            let stack_hex = st.branches.get(&branch_hex).unwrap().0.clone();
            let serial = st.next_serial;
            st.next_serial += 1;
            let cid_hex = derive_mock_commit_hex(
                body_str,
                &branch_hex,
                &root_hex,
                &base_hex,
                parent_hex.as_deref(),
            );
            let attempt_hex = json_str(body_str, "attempt").unwrap_or_else(|| "00".repeat(16));
            let via = json_int(body_str, "via").unwrap_or(1);
            let lww_b64 = json_str(body_str, "lww_b64").unwrap_or_default();
            let commit_json = format!(
                r#"{{"commit_id":"{cid_hex}","layer_stack_id":"{stack_hex}","root_id":"{root_hex}","parent_commit_id":{},"base_layer_id":"{base_hex}","second_parent_id":null,"branch_id":"{branch_hex}","via":{via},"message":null,"merged_from_id":null,"created_ms":1000,"logical":0,"new_canonical":0,"new_stored":0,"new_metadata":0,"lww_b64":"{lww_b64}","displaced_id":null,"attempt":"{attempt_hex}","history_serial":{serial},"caller":null}}"#,
                opt_json_str(parent_hex.as_deref())
            );
            if let Some(b) = st.branches.get_mut(&branch_hex) {
                b.3 = Some(cid_hex.clone());
            }
            st.commits.insert(
                cid_hex.clone(),
                (
                    stack_hex.clone(),
                    root_hex.clone(),
                    base_hex.clone(),
                    parent_hex.clone(),
                ),
            );
            let run_hex = parent_hex.clone().unwrap_or_else(|| cid_hex.clone());
            let depth = if parent_hex.is_some() { 2 } else { 1 };
            st.head_seq += 1;
            let seq = st.head_seq;
            let payload = format!(
                r#"{{"publication":null,"binding_hint_blocks":[],"commit":{commit_json},"commit_lineage":{{"commit_id":"{cid_hex}","run":"{run_hex}","depth":{depth},"newest":{serial},"merged":null}},"branch_advance":{{"branch_id":"{branch_hex}","head_commit_id":"{cid_hex}"}}}}"#
            );
            st.changes
                .push((seq, "commit_fused".to_owned(), payload.clone()));
            let resp = format!(
                r#"{{"outcome":"committed","commit_id":"{cid_hex}","history_serial":{serial},"displaced_id":null,"created_ms":1000,"head_seq":{seq},"incarnation":{},"change_entries":[{{"seq":{seq},"kind":"commit_fused","payload":{payload},"created_ms":100}}]}}"#,
                st.incarnation
            );
            (200, "application/json", vec![], resp.into_bytes())
        }
        ("POST", "/v1/history/op") => handle_history_op(body_str, &mut st),
        ("POST", "/v1/lease/heartbeat") => {
            if body_str.contains("\"release\":true") {
                st.lease_releases += 1;
                return (
                    200,
                    "application/json",
                    vec![],
                    br#"{"active":false,"expires_ms":0,"head_seq":0,"incarnation":1}"#.to_vec(),
                );
            }
            st.lease_heartbeats += 1;
            (
                200,
                "application/json",
                vec![],
                br#"{"active":true,"expires_ms":9999999999,"head_seq":0,"incarnation":1}"#.to_vec(),
            )
        }
        _ => (
            404,
            "application/json",
            vec![],
            br#"{"error":{"code":"not_found"}}"#.to_vec(),
        ),
    }
}

fn handle_history_op(
    body_str: &str,
    st: &mut MockState,
) -> (u16, &'static str, Vec<(&'static str, String)>, Vec<u8>) {
    let op = json_str(body_str, "op").unwrap_or_default();
    let (result_json, change_kind, payload_json) = match op.as_str() {
        "initialize_layerstack" => {
            let stack = json_str(body_str, "stack").unwrap();
            let name = json_str(body_str, "name").unwrap();
            let scope = json_str(body_str, "scope").unwrap();
            let profile = json_str(body_str, "profile").unwrap();
            let root = json_str(body_str, "genesis_root").unwrap();
            let logical = json_int(body_str, "logical").unwrap_or(0);
            let stack_id =
                layerfs_history::identity::LayerStackId::from_slice(&hex_dec(&stack)).unwrap();
            let root_oid = layerfs_content::ObjectId::from_bytes(&hex_dec(&root)).unwrap();
            let genesis = LayerId::derive(stack_id, None, root_oid);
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
            st.layers
                .insert(gen_hex.clone(), (stack.clone(), root.clone()));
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
            let ensure = body_str.contains("\"ensure\":true");
            let src_slice = body_str.split("\"source\":").nth(1).unwrap_or(body_str);
            let src_kind = json_str(src_slice, "kind").unwrap_or_else(|| "layer".to_owned());

            if src_kind == "layer" {
                let layer = json_str(src_slice, "layer").unwrap();
                let Some((l_stack, _)) = st.layers.get(&layer) else {
                    return (
                        404,
                        "application/json",
                        vec![],
                        br#"{"error":{"code":"missing_layer","message":"source layer not found"}}"#
                            .to_vec(),
                    );
                };
                if l_stack != &stack {
                    return (
                        409,
                        "application/json",
                        vec![],
                        br#"{"error":{"code":"integrity","message":"layer ownership mismatch"}}"#
                            .to_vec(),
                    );
                }
            } else if src_kind == "commit" {
                let src_branch = json_str(src_slice, "branch").unwrap();
                let src_commit = json_str(src_slice, "commit").unwrap();
                let Some((b_stack, _, _, b_head)) = st.branches.get(&src_branch) else {
                    return (
                        404,
                        "application/json",
                        vec![],
                        br#"{"error":{"code":"missing_branch","message":"source branch not found"}}"#.to_vec(),
                    );
                };
                if b_stack != &stack {
                    return (
                        409,
                        "application/json",
                        vec![],
                        br#"{"error":{"code":"integrity","message":"branch ownership mismatch"}}"#
                            .to_vec(),
                    );
                }
                if !st.commits.contains_key(&src_commit) {
                    return (
                        404,
                        "application/json",
                        vec![],
                        br#"{"error":{"code":"missing_commit","message":"source commit not found"}}"#.to_vec(),
                    );
                }
                let mut cur = b_head.clone();
                let mut found = false;
                while let Some(c) = cur {
                    if c == src_commit {
                        found = true;
                        break;
                    }
                    cur = st.commits.get(&c).and_then(|row| row.3.clone());
                }
                if !found {
                    return (
                        409,
                        "application/json",
                        vec![],
                        br#"{"error":{"code":"not_in_history","message":"commit not in history"}}"#
                            .to_vec(),
                    );
                }
            }

            if let Some((ex_stack, ex_name, ex_base, ex_head)) = st.branches.get(&branch).cloned() {
                if !ensure {
                    let body = format!(
                        r#"{{"error":{{"code":"name_taken","message":"branch exists"}},"holder_kind":"branch","name":"{name}","state":"live"}}"#
                    );
                    return (409, "application/json", vec![], body.into_bytes());
                }
                if ex_stack != stack || ex_name != name {
                    return (
                        409,
                        "application/json",
                        vec![],
                        br#"{"error":{"code":"integrity","message":"branch identity mismatch"}}"#
                            .to_vec(),
                    );
                }
                let s = &st.stacks[&stack];
                let base_root = st.layers[&ex_base].1.clone();
                let head_root = ex_head.as_ref().map(|h| st.commits[h].1.clone());
                let effective_root = head_root.clone().unwrap_or_else(|| base_root.clone());
                let head_json = opt_json_str(ex_head.as_deref());
                let head_root_json = opt_json_str(head_root.as_deref());
                let snap = format!(
                    r#"{{"branch":{{"id":"{branch}","stack":"{stack}","name":"{name}","base_layer":"{ex_base}","head_commit":{head_json},"forked_from":"{ex_base}"}},"head_root":{head_root_json},"base_root":"{base_root}","effective_root":"{effective_root}","scope":"{}","profile":"{}"}}"#,
                    s.1, s.2
                );
                let resp = format!(
                    r#"{{"op":"fork","result":{{"existing":true,"snapshot":{snap}}},"head_seq":{},"incarnation":{},"change_entries":[]}}"#,
                    st.head_seq, st.incarnation
                );
                return (200, "application/json", vec![], resp.into_bytes());
            }

            let base = json_str(src_slice, "layer").unwrap_or_else(|| st.stacks[&stack].3.clone());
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
        "commit_branch" => {
            let branch_hex = json_str(body_str, "branch").unwrap();
            let base_hex = json_str(body_str, "expected_base").unwrap();
            let root_hex = json_str(body_str, "candidate_root").unwrap();
            let parent_hex = json_str(body_str, "expected_head");
            let stack_hex = st.branches[&branch_hex].0.clone();
            let serial = st.next_serial;
            st.next_serial += 1;
            let cid_hex = derive_mock_commit_hex(
                body_str,
                &branch_hex,
                &root_hex,
                &base_hex,
                parent_hex.as_deref(),
            );
            let attempt_hex = json_str(body_str, "attempt");
            let via = json_int(body_str, "via").unwrap_or(1);
            let lww_b64 = json_str(body_str, "lww_b64").unwrap_or_default();
            let commit_json = format!(
                r#"{{"commit_id":"{cid_hex}","layer_stack_id":"{stack_hex}","root_id":"{root_hex}","parent_commit_id":{},"base_layer_id":"{base_hex}","second_parent_id":null,"branch_id":"{branch_hex}","via":{via},"message":null,"merged_from_id":null,"created_ms":1000,"logical":0,"new_canonical":0,"new_stored":0,"new_metadata":0,"lww_b64":"{lww_b64}","displaced_id":null,"attempt":{},"history_serial":{serial},"caller":null}}"#,
                opt_json_str(parent_hex.as_deref()),
                opt_json_str(attempt_hex.as_deref())
            );
            st.branches.get_mut(&branch_hex).unwrap().3 = Some(cid_hex.clone());
            st.commits.insert(
                cid_hex.clone(),
                (
                    stack_hex.clone(),
                    root_hex.clone(),
                    base_hex.clone(),
                    parent_hex.clone(),
                ),
            );
            let run_hex = parent_hex.unwrap_or_else(|| cid_hex.clone());
            let p = format!(
                r#"{{"commit":{commit_json},"commit_lineage":{{"commit_id":"{cid_hex}","run":"{run_hex}","depth":1,"newest":{serial},"merged":null}},"branch_advance":{{"branch_id":"{branch_hex}","head_commit_id":"{cid_hex}"}}}}"#
            );
            (
                format!(r#"{{"outcome":"committed","commit":{commit_json},"displaced":null}}"#),
                Some("commit_branch"),
                p,
            )
        }
        "reserve_inodes" => {
            let scope = json_str(body_str, "scope").unwrap();
            let count = json_int(body_str, "count").unwrap_or(1);
            let hw = st.scope_alloc.get(&scope).copied().unwrap_or(0);
            let next_hw = hw + count;
            st.scope_alloc.insert(scope.clone(), next_hw);
            let start = hw + 1;
            let p = format!(
                r#"{{"scope_id":"{scope}","highwater":{next_hw},"authority_id":"{}"}}"#,
                st.catalog_id_hex
            );
            (
                format!(
                    r#"{{"reservation":{{"scope":"{scope}","start":{start},"count":{count}}}}}"#
                ),
                Some("reserve_inodes"),
                p,
            )
        }
        "record_init" => (
            r#"{"ok":true}"#.to_owned(),
            Some("record_init"),
            body_str.to_owned(),
        ),
        "gc_register" => (r#"{"ok":true}"#.to_owned(), None, "{}".to_owned()),
        "gc_register_mount" => (
            r#"{"markers":{"kind":"not_read"}}"#.to_owned(),
            None,
            "{}".to_owned(),
        ),
        "gc_release" => (r#"{"released":true}"#.to_owned(), None, "{}".to_owned()),
        _ => (r#"{"ok":true}"#.to_owned(), None, "{}".to_owned()),
    };

    let change_arr = if let Some(kind) = change_kind {
        st.head_seq += 1;
        let seq = st.head_seq;
        st.changes
            .push((seq, kind.to_owned(), payload_json.clone()));
        format!(r#"[{{"seq":{seq},"kind":"{kind}","payload":{payload_json},"created_ms":100}}]"#)
    } else {
        "[]".to_owned()
    };
    let resp = format!(
        r#"{{"op":"{op}","result":{result_json},"head_seq":{},"incarnation":{},"change_entries":{change_arr}}}"#,
        st.head_seq, st.incarnation
    );
    (200, "application/json", vec![], resp.into_bytes())
}

fn build_publish_change_payload(body_str: &str) -> String {
    // Pass packs/objects/inode_values/signatures straight into change payload, adding null ancestors_b64.
    let mut out = body_str.trim().to_owned();
    if out.ends_with('}') {
        out.pop();
        out.push_str(r#","totals_delta":{"canonical":0,"stored":0,"metadata":0}}"#);
    }
    out
}

fn derive_mock_commit_hex(
    body_str: &str,
    branch_hex: &str,
    root_hex: &str,
    base_hex: &str,
    parent_hex: Option<&str>,
) -> String {
    let branch_id = layerfs_history::identity::BranchId::from_slice(&hex_dec(branch_hex)).unwrap();
    let root = layerfs_content::ObjectId::from_bytes(&hex_dec(root_hex)).unwrap();
    let base = LayerId::from_slice(&hex_dec(base_hex)).unwrap();
    let parent = parent_hex.map(|p| CommitId::from_slice(&hex_dec(p)).unwrap());
    let attempt_hex = json_str(body_str, "attempt");
    let attempt =
        attempt_hex.map(|a| layerfs_history::CommitAttempt::from_slice(&hex_dec(&a)).unwrap());
    let meta = CommitMeta {
        branch: Some(branch_id),
        via: layerfs_history::records::CommitVia::Workspace,
        message: None,
        merged_from: None,
        time_ms: 1000,
        statistics: layerfs_history::CommitStatistics::default(),
        lww: Vec::new(),
        lww_truncated: false,
        units: Vec::new(),
        displaced: None,
        attempt,
        caller: None,
    };
    let cid = CommitId::derive(root, parent, base, None, &meta);
    hex_enc(cid.as_slice())
}

fn opt_json_str(s: Option<&str>) -> String {
    match s {
        Some(v) => format!(r#""{v}""#),
        None => "null".to_owned(),
    }
}

fn json_str(src: &str, key: &str) -> Option<String> {
    let pat = format!(r#""{key}":"#);
    let idx = src.find(&pat)? + pat.len();
    let rest = src[idx..].trim_start();
    if let Some(after_q) = rest.strip_prefix('"') {
        let end = after_q.find('"')?;
        Some(after_q[..end].to_owned())
    } else {
        None
    }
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

fn count_publish_rows(body: &str) -> usize {
    let mut total = 0usize;
    for key in ["packs", "objects", "inode_values", "signatures"] {
        total += count_json_array_items(body, key);
    }
    if let Some(idx) = body.find("\"release_ordinals\":") {
        let rest = body[idx + "\"release_ordinals\":".len()..].trim_start();
        if !rest.starts_with("null") {
            total += 1;
        }
    }
    total
}

fn count_json_array_items(body: &str, key: &str) -> usize {
    let pat = format!(r#""{key}":"#);
    let Some(start) = body.find(&pat) else {
        return 0;
    };
    let rest = body[start + pat.len()..].trim_start();
    if !rest.starts_with('[') {
        return 0;
    }
    let mut depth = 0usize;
    let mut items = 0usize;
    let mut in_str = false;
    let mut escape = false;
    for b in rest.bytes() {
        if in_str {
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_str = false;
            }
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' | b'{' => {
                if depth == 1 && b == b'{' {
                    items += 1;
                }
                depth += 1;
            }
            b']' | b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    break;
                }
            }
            _ => {}
        }
    }
    items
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
