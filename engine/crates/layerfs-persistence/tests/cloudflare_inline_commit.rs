//! Integration tests for V-03 (inline `/v1/open` lease, fresh-lease reuse,
//! fresh-sync skip), V-04 (`POST /v1/commit/fused-inline` with 0 S3 PUTs & fallback),
//! and V-05 (`/v1/open` + `commit/fused` `{ 4096, 16384 }` pre-reservation & partial mismatch guard).
use layerfs_content::{ObjectId, ObjectRole};
use layerfs_history::identity::{
    BranchId, CommitAttempt, HistoryName, LayerId, LayerStackId, NodeId,
};
use layerfs_history::records::{
    CommitMeta, CommitOutcome, CommitRequest, CommitVia, ForkRequest, ForkSource,
    StackInitialization,
};
use layerfs_history::{CommitStatistics, HistoryCatalog, HistoryCatalogConfig};
use layerfs_persistence::{CloudflareHandles, CloudflareR2Config, CloudflareSelection};
use layerfs_storage::location::{ObjectLocation, PackDomain};
use layerfs_storage::port::{
    GroupRead, PackPersistence, PackRange, Publication, PublishedPack, Reserve,
};
use layerfs_storage::StoragePolicy;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

struct TempDir(std::path::PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(1);
        let p = std::env::temp_dir().join(format!(
            "layerfs-cf-inline-{}-{}-{label}",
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

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

fn hex_decode(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16).unwrap() as u8;
        let lo = (pair[1] as char).to_digit(16).unwrap() as u8;
        out.push((hi << 4) | lo);
    }
    out
}

fn json_str(body: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let start = body.find(&pat)? + pat.len();
    let end = start + body[start..].find('"')?;
    Some(body[start..end].to_owned())
}

fn json_num(body: &str, key: &str) -> Option<i64> {
    let pat = format!("\"{key}\":");
    let start = body.find(&pat)? + pat.len();
    let rest = &body[start..];
    let end = rest
        .find(|c: char| !c.is_ascii_digit() && c != '-')
        .unwrap_or(rest.len());
    rest[..end].parse::<i64>().ok()
}

#[derive(Default)]
struct State {
    advertise_inline: bool,
    inline_max_bytes: usize,
    binding_hex: String,
    catalog_id_hex: String,
    trace_salt_hex: String,
    next_pack_id: i64,
    next_ordinal: i64,
    next_serial: i64,
    head_seq: u64,
    changes: Vec<(u64, String, String)>,
    r2_objects: BTreeMap<String, Vec<u8>>,
    counts: BTreeMap<String, usize>,
    last_open_has_lease: bool,
    last_open_reserve_packs: Option<i64>,
    last_open_reserve_ordinals: Option<i64>,
    r2_puts: usize,
    r2_gets: usize,
    last_inline_pack_count: usize,
    last_inline_pack_bytes: usize,
    last_fused_had_reserve: bool,
    last_fused_reserve_packs: Option<i64>,
    last_fused_reserve_ordinals: Option<i64>,
    last_lane_hold_reserve: Option<(i64, i64)>,
    lane_hold_reserves: Vec<(i64, i64)>,
    ordinal_jump_before_fused_reserve: i64,
    stack: Option<(String, String, String, String)>, // (stack_id, layer_id, scope, profile)
    branch: Option<(String, String, String, Option<String>)>, // (branch_id, name, base, head)
}

impl State {
    fn bump(&mut self, key: &str) {
        *self.counts.entry(key.to_owned()).or_insert(0) += 1;
    }
    fn count(&self, key: &str) -> usize {
        self.counts.get(key).copied().unwrap_or(0)
    }
    fn push_change(&mut self, kind: &str, payload: String) -> String {
        self.head_seq += 1;
        let seq = self.head_seq;
        let entry = format!(
            r#"{{"seq":{seq},"kind":"{kind}","payload":{payload},"created_ms":1700000000000}}"#
        );
        self.changes.push((seq, kind.to_owned(), entry.clone()));
        entry
    }
    fn reserve_pair(&mut self, packs: i64, ordinals: i64) -> (String, String) {
        let fp = self.next_pack_id;
        let fo = self.next_ordinal;
        self.next_pack_id += packs;
        self.next_ordinal += ordinals;
        let payload = format!(
            r#"{{"next_pack_id":{},"next_ordinal":{}}}"#,
            self.next_pack_id, self.next_ordinal
        );
        let entry = self.push_change("reserve", payload);
        let reserved = format!(
            r#"{{"first_pack_id":{fp},"packs":{packs},"first_ordinal":{fo},"ordinals":{ordinals}}}"#
        );
        (reserved, entry)
    }
}

struct MockSrv {
    worker_url: String,
    r2_endpoint: String,
    state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
    do_addr: SocketAddr,
    r2_addr: SocketAddr,
    threads: Vec<JoinHandle<()>>,
}

impl MockSrv {
    fn start(advertise_inline: bool, inline_max_bytes: usize) -> Self {
        let state = Arc::new(Mutex::new(State {
            advertise_inline,
            inline_max_bytes,
            next_pack_id: 1,
            next_ordinal: 1,
            next_serial: 1,
            ..Default::default()
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let do_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let r2_l = TcpListener::bind("127.0.0.1:0").unwrap();
        let do_addr = do_l.local_addr().unwrap();
        let r2_addr = r2_l.local_addr().unwrap();
        do_l.set_nonblocking(true).unwrap();
        r2_l.set_nonblocking(true).unwrap();
        let t1 = spawn_loop(do_l, Arc::clone(&state), Arc::clone(&stop), true);
        let t2 = spawn_loop(r2_l, Arc::clone(&state), Arc::clone(&stop), false);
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

impl Drop for MockSrv {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.do_addr);
        let _ = TcpStream::connect(self.r2_addr);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

fn spawn_loop(
    listener: TcpListener,
    state: Arc<Mutex<State>>,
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
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(_) => break,
            }
        }
    })
}

fn handle_conn(
    mut stream: TcpStream,
    state: Arc<Mutex<State>>,
    stop: Arc<AtomicBool>,
    is_do: bool,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    while !stop.load(Ordering::Acquire) {
        let mut req_line = String::new();
        match reader.read_line(&mut req_line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_owned();
        let full_path = parts.next().unwrap_or("/").to_owned();
        let mut content_len = 0usize;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            if line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 && reader.read_exact(&mut body).is_err() {
            return;
        }
        let (status, resp_body) = if is_do {
            handle_do(&method, &full_path, &body, &state)
        } else {
            handle_r2(&method, &full_path, &body, &state)
        };
        let resp = format!(
            "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{resp_body}",
            resp_body.len()
        );
        if stream.write_all(resp.as_bytes()).is_err() {
            return;
        }
        let _ = stream.flush();
    }
}

fn handle_r2(
    method: &str,
    full_path: &str,
    body: &[u8],
    state: &Arc<Mutex<State>>,
) -> (u16, String) {
    let key = full_path
        .split('?')
        .next()
        .unwrap_or("")
        .trim_start_matches('/')
        .strip_prefix("layerfs-packs/")
        .unwrap_or(full_path)
        .to_owned();
    let mut st = state.lock().unwrap();
    match method {
        "PUT" => {
            st.r2_puts += 1;
            st.r2_objects.insert(key, body.to_vec());
            (200, String::new())
        }
        "GET" => {
            st.r2_gets += 1;
            match st.r2_objects.get(&key) {
                Some(bytes) => (200, String::from_utf8_lossy(bytes).into_owned()),
                None => (404, "<Error/>".to_owned()),
            }
        }
        _ => (200, String::new()),
    }
}

fn handle_do(
    method: &str,
    full_path: &str,
    body: &[u8],
    state: &Arc<Mutex<State>>,
) -> (u16, String) {
    let path_only = full_path.split('?').next().unwrap_or(full_path);
    let v1 = path_only
        .find("/v1/")
        .map(|i| &path_only[i..])
        .unwrap_or(path_only);
    let mut st = state.lock().unwrap();
    st.bump(&format!("{method} {v1}"));

    match (method, v1) {
        ("POST", "/v1/init") => {
            let text = std::str::from_utf8(body).unwrap();
            st.binding_hex = json_str(text, "binding_key").unwrap();
            st.catalog_id_hex = json_str(text, "catalog_id").unwrap();
            st.trace_salt_hex = json_str(text, "trace_salt").unwrap();
            (200, r#"{"ok":true,"head_seq":0}"#.to_owned())
        }
        ("POST", "/v1/open") => {
            let text = std::str::from_utf8(body).unwrap();
            st.last_open_has_lease = text.contains("\"lease\":");
            let mut extra = String::new();
            if let Some(pos) = text.find("\"reserve\":{") {
                let sub = &text[pos..];
                let p = json_num(sub, "packs").unwrap_or(0);
                let o = json_num(sub, "ordinals").unwrap_or(0);
                st.last_open_reserve_packs = Some(p);
                st.last_open_reserve_ordinals = Some(o);
                let (reserved_json, entry) = st.reserve_pair(p, o);
                extra.push_str(&format!(
                    r#","reserved":{reserved_json},"change_entries":[{entry}]"#
                ));
            }
            if st.last_open_has_lease {
                let lease_id = json_str(text, "lease_id").unwrap_or_else(|| "l1".to_owned());
                extra.push_str(&format!(
                    r#","lease":{{"lease_id":"{lease_id}","active":true,"expires_ms":9999999999}}"#
                ));
            }
            if st.advertise_inline {
                extra.push_str(&format!(
                    r#","capabilities":{{"commit_fused_inline":true,"inline_pack_max_bytes":{}}}"#,
                    st.inline_max_bytes
                ));
            }
            let entries: Vec<String> = st.changes.iter().map(|(_, _, e)| e.clone()).collect();
            let sync = format!(
                r#","sync":{{"reset_required":false,"min_seq":1,"entries":[{}],"has_more":false}}"#,
                entries.join(",")
            );
            let resp = format!(
                r#"{{"ok":true,"binding_key":"{}","catalog_id":"{}","incarnation":1,"r2_prefix":"","schema_version":1,"head_seq":{},"snapshot_seq":0,"compacted_seq":0,"history_meta":{{"catalog_id":"{}","catalog_incarnation":1,"binding_key":"{}","identity_format":3,"schema_version":1,"next_history_serial":{},"schema_source":"cf","schema_definition":"1"}},"store_policy":{{"schema_version":1,"format_profile":1,"small_file_threshold_bytes":131072,"whole_file_delta_max_depth":16,"chunk_delta_max_depth":16,"metadata_delta_max_depth":8,"next_pack_id":{},"next_ordinal":{},"trace_salt":"{}"}}{extra}{sync}}}"#,
                st.binding_hex,
                st.catalog_id_hex,
                st.head_seq,
                st.catalog_id_hex,
                st.binding_hex,
                st.next_serial,
                st.next_pack_id,
                st.next_ordinal,
                st.trace_salt_hex,
            );
            (200, resp)
        }
        ("GET", "/v1/sync") => {
            let after_seq = full_path
                .split("after_seq=")
                .nth(1)
                .and_then(|s| s.split('&').next())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
            let entries: Vec<String> = st
                .changes
                .iter()
                .filter(|(s, _, _)| *s > after_seq)
                .map(|(_, _, e)| e.clone())
                .collect();
            (
                200,
                format!(
                    r#"{{"reset_required":false,"min_seq":1,"entries":[{}],"has_more":false,"head_seq":{},"incarnation":1}}"#,
                    entries.join(","),
                    st.head_seq
                ),
            )
        }
        ("POST", "/v1/lane/hold") => {
            let text = std::str::from_utf8(body).unwrap();
            let mut entries = Vec::new();
            let mut reserved_field = String::new();
            if let Some(pos) = text.find("\"reserve\":{") {
                let sub = &text[pos..];
                let p = json_num(sub, "packs").unwrap_or(0);
                let o = json_num(sub, "ordinals").unwrap_or(0);
                st.last_lane_hold_reserve = Some((p, o));
                st.lane_hold_reserves.push((p, o));
                let (reserved_json, reserve_entry) = st.reserve_pair(p, o);
                entries.push(reserve_entry);
                reserved_field = format!(r#","reserved":{reserved_json}"#);
            } else {
                st.last_lane_hold_reserve = None;
            }
            (
                200,
                format!(
                    r#"{{"owner_token":"tok-1","unmoved":true,"head_seq":{},"incarnation":1,"change_entries":[{}]{reserved_field}}}"#,
                    st.head_seq,
                    entries.join(",")
                ),
            )
        }
        ("POST", "/v1/lane/pass") => (
            200,
            format!(
                r#"{{"released":true,"head_seq":{},"incarnation":1}}"#,
                st.head_seq
            ),
        ),
        ("POST", "/v1/lease/heartbeat") => (
            200,
            r#"{"lease_id":"l","active":true,"expires_ms":9999999999,"head_seq":0,"incarnation":1}"#
                .to_owned(),
        ),
        ("POST", "/v1/reserve") => {
            let text = std::str::from_utf8(body).unwrap();
            let packs = json_num(text, "packs").unwrap_or(0);
            let ords = json_num(text, "ordinals").unwrap_or(0);
            let fp = st.next_pack_id;
            let fo = st.next_ordinal;
            let (_, entry) = st.reserve_pair(packs, ords);
            (
                200,
                format!(
                    r#"{{"first_pack_id":{fp},"first_ordinal":{fo},"head_seq":{},"incarnation":1,"change_entries":[{entry}]}}"#,
                    st.head_seq
                ),
            )
        }
        ("POST", "/v1/history/op") => {
            let text = std::str::from_utf8(body).unwrap();
            let op = json_str(text, "op").unwrap_or_default();
            if op == "initialize_layerstack" {
                let stack_id = json_str(text, "stack").unwrap();
                let name = json_str(text, "name").unwrap();
                let scope = json_str(text, "scope").unwrap();
                let profile = json_str(text, "profile").unwrap();
                let root = json_str(text, "genesis_root").unwrap();
                let layer_id_obj = LayerId::derive(
                    LayerStackId::from_slice(&hex_decode(&stack_id)).unwrap(),
                    None,
                    ObjectId::from_bytes(&hex_decode(&root)).unwrap(),
                );
                let layer_id = hex_encode(layer_id_obj.as_slice());
                let serial = st.next_serial;
                st.next_serial += 1;
                st.stack = Some((stack_id.clone(), layer_id.clone(), scope.clone(), profile.clone()));
                let payload = format!(
                    r#"{{"layer_stack":{{"id":"{stack_id}","name":"{name}","scope":"{scope}","profile":"{profile}","head_layer":"{layer_id}"}},"genesis_layer":{{"layer_id":"{layer_id}","root_id":"{root}","logical":0,"history_serial":{serial}}}}}"#
                );
                let entry = st.push_change("initialize_layerstack", payload);
                return (
                    200,
                    format!(
                        r#"{{"result":{{"layer_stack":{{"id":"{stack_id}","name":"{name}","scope":"{scope}","profile":"{profile}","head_layer":"{layer_id}"}}}},"head_seq":{},"incarnation":1,"change_entries":[{entry}]}}"#,
                        st.head_seq
                    ),
                );
            }
            if op == "fork" {
                let stack_id = json_str(text, "stack").unwrap();
                let branch_id = json_str(text, "branch").unwrap();
                let name = json_str(text, "name").unwrap();
                let base = st.stack.as_ref().unwrap().1.clone();
                st.branch = Some((branch_id.clone(), name.clone(), base.clone(), None));
                let payload = format!(
                    r#"{{"snapshot":{{"branch":{{"id":"{branch_id}","stack":"{stack_id}","name":"{name}","base_layer":"{base}","forked_from":null,"head_commit":null}}}}}}"#
                );
                let entry = st.push_change("fork", payload);
                return (
                    200,
                    format!(
                        r#"{{"result":{{"existing":false,"snapshot":{{"branch":{{"id":"{branch_id}","stack":"{stack_id}","name":"{name}","base_layer":"{base}","forked_from":null,"head_commit":null}}}}}},"head_seq":{},"incarnation":1,"change_entries":[{entry}]}}"#,
                        st.head_seq
                    ),
                );
            }
            (400, r#"{"error":{"code":"invalid_input","message":"unsupported op"}}"#.to_owned())
        }
        ("POST", "/v1/commit/fused-inline") => {
            assert!(body.len() >= 4);
            let json_len = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
            let json_text = std::str::from_utf8(&body[4..4 + json_len]).unwrap();
            let mut offset = 4 + json_len;
            let mut pack_count = 0usize;
            let mut pack_bytes = 0usize;
            let inline_start =
                json_text.find("\"inline_packs\":[").unwrap() + "\"inline_packs\":[".len();
            let inline_end = inline_start + json_text[inline_start..].find(']').unwrap();
            let inline_slice = &json_text[inline_start..inline_end];
            let mut search = 0usize;
            while let Some(rel) = inline_slice[search..].find("\"digest\":\"") {
                let d_start = search + rel + "\"digest\":\"".len();
                let d_end = d_start + inline_slice[d_start..].find('"').unwrap();
                let digest = &inline_slice[d_start..d_end];
                let len = json_num(&inline_slice[d_end..], "length").unwrap() as usize;
                let slice = &body[offset..offset + len];
                offset += len;
                st.r2_objects
                    .insert(format!("packs/{digest}"), slice.to_vec());
                pack_count += 1;
                pack_bytes += len;
                search = d_end;
            }
            assert_eq!(offset, body.len(), "frame must match exact pack bytes");
            st.last_inline_pack_count = pack_count;
            st.last_inline_pack_bytes = pack_bytes;
            handle_fused_json(json_text, &mut st)
        }
        ("POST", "/v1/commit/fused") => {
            let text = std::str::from_utf8(body).unwrap();
            handle_fused_json(text, &mut st)
        }
        _ => (404, r#"{"error":{"code":"not_found","message":"unknown"}}"#.to_owned()),
    }
}

fn handle_fused_json(text: &str, st: &mut State) -> (u16, String) {
    let branch_id = json_str(text, "branch").unwrap();
    let expected_head = json_str(text, "expected_head");
    let expected_base = json_str(text, "expected_base").unwrap();
    let candidate_root = json_str(text, "candidate_root").unwrap();
    let attempt = json_str(text, "attempt").unwrap();
    let stack_id = st.stack.as_ref().unwrap().0.clone();
    let meta = CommitMeta {
        branch: Some(BranchId::from_slice(&hex_decode(&branch_id)).unwrap()),
        via: CommitVia::Workspace,
        message: None,
        merged_from: None,
        time_ms: 1_700_000_000_000,
        statistics: CommitStatistics::default(),
        lww: Vec::new(),
        lww_truncated: false,
        units: Vec::new(),
        displaced: None,
        attempt: Some(CommitAttempt::from_slice(&hex_decode(&attempt)).unwrap()),
        caller: None,
    };
    let cid_bytes = layerfs_history::identity::CommitId::derive(
        ObjectId::from_bytes(&hex_decode(&candidate_root)).unwrap(),
        expected_head
            .as_deref()
            .and_then(|h| layerfs_history::identity::CommitId::from_slice(&hex_decode(h)).ok()),
        LayerId::from_slice(&hex_decode(&expected_base)).unwrap(),
        None,
        &meta,
    );
    let cid_hex = hex_encode(cid_bytes.as_slice());
    let serial = st.next_serial;
    st.next_serial += 1;
    let parent_json = expected_head
        .as_deref()
        .map(|h| format!("\"{h}\""))
        .unwrap_or_else(|| "null".to_owned());
    let payload = format!(
        r#"{{"publication":null,"binding_hint_blocks":[],"commit":{{"commit_id":"{cid_hex}","layer_stack_id":"{stack_id}","root_id":"{candidate_root}","parent_commit_id":{parent_json},"base_layer_id":"{expected_base}","second_parent_id":null,"branch_id":"{branch_id}","via":1,"message":null,"merged_from_id":null,"created_ms":1700000000000,"logical":0,"new_canonical":0,"new_stored":0,"new_metadata":0,"lww_b64":"","displaced_id":null,"attempt":"{attempt}","history_serial":{serial},"caller":null}},"commit_lineage":{{"commit_id":"{cid_hex}","run":"{cid_hex}","depth":0,"newest":{serial},"merged":null}},"branch_advance":{{"branch_id":"{branch_id}","head_commit_id":"{cid_hex}"}}}}"#
    );
    let commit_entry = st.push_change("commit_fused", payload);
    let mut entries = vec![commit_entry];
    let mut reserved_field = String::new();
    st.last_fused_had_reserve = text.contains("\"reserve\":{");
    st.last_fused_reserve_packs = None;
    st.last_fused_reserve_ordinals = None;
    if let Some(pos) = text.find("\"reserve\":{") {
        let sub = &text[pos..];
        let p = json_num(sub, "packs").unwrap_or(0);
        let o = json_num(sub, "ordinals").unwrap_or(0);
        st.last_fused_reserve_packs = Some(p);
        st.last_fused_reserve_ordinals = Some(o);
        if st.ordinal_jump_before_fused_reserve > 0 {
            let jump = st.ordinal_jump_before_fused_reserve;
            st.ordinal_jump_before_fused_reserve = 0;
            st.next_ordinal += jump;
        }
        let (reserved_json, reserve_entry) = st.reserve_pair(p, o);
        entries.push(reserve_entry);
        reserved_field = format!(r#","reserved":{reserved_json}"#);
    }
    if let Some(br) = st.branch.as_mut() {
        br.3 = Some(cid_hex.clone());
    }
    (
        200,
        format!(
            r#"{{"outcome":"committed","commit_id":"{cid_hex}","history_serial":{serial},"displaced_id":null,"created_ms":1700000000000,"head_seq":{},"incarnation":1,"change_entries":[{}]{reserved_field}}}"#,
            st.head_seq,
            entries.join(",")
        ),
    )
}

fn make_selection(srv: &MockSrv, cache_dir: &std::path::Path) -> CloudflareSelection {
    let mut sel = CloudflareSelection::new(
        &srv.worker_url,
        "inline-store",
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
    sel.prefetch_max_packs = 0;
    sel
}

fn make_pack_bytes(len: usize, seed: u8) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    let len_le = (len as u32).to_le_bytes();
    buf[0..8].copy_from_slice(b"LFPACK\0\0");
    buf[8..12].copy_from_slice(&24u32.to_le_bytes());
    buf[12..16].copy_from_slice(&1u32.to_le_bytes());
    buf[16..20].copy_from_slice(&len_le);
    buf[20..24].copy_from_slice(&0u32.to_le_bytes());
    if len > 40 {
        buf[40..].fill(seed);
    }
    buf
}

fn init_branch(
    handles: &CloudflareHandles,
    seed: u8,
) -> (
    LayerStackId,
    LayerId,
    BranchId,
    ObjectId,
    ObjectId,
    ObjectId,
) {
    let stack_id = LayerStackId::from_slice(&[0x31; 17]).unwrap();
    let br_id = BranchId::from_slice(&[0x11; 17]).unwrap();
    let scope = ObjectId::for_bytes(&[seed, 1]);
    let profile = ObjectId::for_bytes(&[seed, 2]);
    let gen_root = ObjectId::for_bytes(&[seed, 3]);
    let stack = handles
        .history
        .initialize_layerstack(&StackInitialization {
            stack: stack_id,
            name: HistoryName::new("proj-inline").unwrap(),
            scope,
            profile,
            genesis_root: gen_root,
            logical: 0,
        })
        .unwrap();
    let _ = handles
        .history
        .fork(&ForkRequest {
            stack: stack_id,
            branch: br_id,
            name: HistoryName::new("main").unwrap(),
            source: ForkSource::Layer(stack.head_layer),
        })
        .unwrap();
    (stack_id, stack.head_layer, br_id, scope, profile, gen_root)
}

#[allow(clippy::too_many_arguments)]
fn commit_req(
    br_id: BranchId,
    expected_head: Option<layerfs_history::identity::CommitId>,
    base_layer: LayerId,
    expected_root: ObjectId,
    candidate_root: ObjectId,
    profile: ObjectId,
    scope: ObjectId,
    attempt_byte: u8,
) -> CommitRequest {
    CommitRequest {
        branch: br_id,
        expected_head,
        expected_base: base_layer,
        expected_root,
        candidate_root,
        profile,
        scope,
        second_parent: None,
        required_head: Some(
            expected_head
                .map(NodeId::Commit)
                .unwrap_or(NodeId::Layer(base_layer)),
        ),
        force: false,
        meta: CommitMeta {
            branch: Some(br_id),
            via: CommitVia::Workspace,
            message: None,
            time_ms: 1_700_000_000_000,
            merged_from: None,
            statistics: CommitStatistics::default(),
            lww: Vec::new(),
            lww_truncated: false,
            units: Vec::new(),
            displaced: None,
            attempt: Some(CommitAttempt::from_slice(&[attempt_byte; 16]).unwrap()),
            caller: None,
        },
    }
}

#[test]
fn inline_fused_commit_uses_zero_s3_puts_zero_reserve_rtts_and_reuses_fresh_lease() {
    let srv = MockSrv::start(true, 2 * 1024 * 1024);
    let cache = TempDir::new("inline-happy");
    let sel = make_selection(&srv, cache.path());
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"inline-binding-01".to_vec(),
        cursor_key: [0x11; 32],
    };

    let handles = CloudflareHandles::create(&sel, StoragePolicy::default(), &cfg).unwrap();
    {
        let st = srv.state.lock().unwrap();
        assert!(st.last_open_has_lease, "/v1/open must include inline lease");
        assert_eq!(st.last_open_reserve_packs, Some(4096));
        assert_eq!(st.last_open_reserve_ordinals, Some(16384));
        assert_eq!(
            st.count("POST /v1/lease/heartbeat"),
            0,
            "inline lease must skip initial blocking /v1/lease/heartbeat"
        );
    }

    // One-shot fresh inline lease reuse: 1st verify_lease within 5s issues 0 heartbeat RTTs,
    // 2nd explicit verify_lease hits /v1/lease/heartbeat live.
    assert!(handles.storage.verify_lease().unwrap().unwrap().active);
    assert_eq!(
        srv.state.lock().unwrap().count("POST /v1/lease/heartbeat"),
        0
    );
    assert!(handles.storage.verify_lease().unwrap().unwrap().active);
    assert_eq!(
        srv.state.lock().unwrap().count("POST /v1/lease/heartbeat"),
        1
    );

    let (stack_id, base_layer, br_id, scope, profile, gen_root) = init_branch(&handles, 7);

    // Commit #1: Reserve full Save blocks (4096 packs, 16384 ordinals) -> 0 /v1/reserve RTTs!
    let r_ord1 = handles
        .storage
        .reserve(Reserve {
            packs: 0,
            ordinals: 16384,
        })
        .unwrap();
    let r_pack1 = handles
        .storage
        .reserve(Reserve {
            packs: 4096,
            ordinals: 0,
        })
        .unwrap();
    assert_eq!(r_ord1.first_ordinal, 1);
    assert_eq!(r_pack1.first_pack_id, 1);
    assert_eq!(srv.state.lock().unwrap().count("POST /v1/reserve"), 0);

    let pack_bytes = Arc::new(make_pack_bytes(1024, 0x33));
    let pack = PublishedPack::seal(
        r_pack1.first_pack_id,
        PackDomain::Metadata,
        Arc::clone(&pack_bytes),
    );
    let pack_info = pack.info();
    let tail1 = Publication {
        packs: vec![pack],
        objects: vec![ObjectLocation {
            object_id: ObjectId::for_bytes(b"inline-obj-1"),
            role: ObjectRole::InodeLeaf,
            canonical_length: 12,
            pack_id: r_pack1.first_pack_id,
            group_number: 0,
            record_number: 0,
            base: None,
        }],
        inode_values: Vec::new(),
        signatures: Vec::new(),
        release_ordinals: Some((r_ord1.first_ordinal, 16384)),
    };
    let root1 = ObjectId::for_bytes(b"root-1");
    let req1 = commit_req(
        br_id, None, base_layer, gen_root, root1, profile, scope, 0x21,
    );
    let out1 = handles
        .history
        .committer()
        .commit(Some(&tail1), stack_id, &req1, &[])
        .unwrap();
    let cid1 = match out1 {
        CommitOutcome::Committed { record, .. } => record.id,
        other => panic!("expected Committed, got {other:?}"),
    };
    {
        let st = srv.state.lock().unwrap();
        assert_eq!(st.count("POST /v1/commit/fused-inline"), 1);
        assert_eq!(st.count("POST /v1/commit/fused"), 0);
        assert_eq!(st.count("POST /v1/reserve"), 0);
        assert_eq!(st.r2_puts, 0, "inline commit must perform 0 S3 PUTs");
        assert_eq!(st.last_inline_pack_count, 1);
        assert_eq!(st.last_inline_pack_bytes, 1024);
        assert!(
            st.last_fused_had_reserve,
            "commit/fused-inline must piggyback reserve refill"
        );
    }

    // Populated local PackCache: reading back must issue 0 R2 GETs.
    let mut answers = Vec::new();
    handles
        .storage
        .read_groups(
            &[GroupRead {
                pack: pack_info,
                ranges: vec![PackRange {
                    offset: 0,
                    length: 1024,
                }],
            }],
            &mut answers,
        )
        .unwrap();
    assert_eq!(answers.len(), 1);
    assert_eq!(srv.state.lock().unwrap().r2_gets, 0);

    // Commit #2: refilled { 4096, 16384 } merged with tail1's released [1, 16385)
    // satisfies Commit #2 with 0 /v1/reserve RTTs while retaining [16385, 32769).
    let r_ord2 = handles
        .storage
        .reserve(Reserve {
            packs: 0,
            ordinals: 16384,
        })
        .unwrap();
    let r_pack2 = handles
        .storage
        .reserve(Reserve {
            packs: 4096,
            ordinals: 0,
        })
        .unwrap();
    assert_eq!(r_pack2.first_pack_id, 4097);
    assert_eq!(r_ord2.first_ordinal, 1);
    assert_eq!(srv.state.lock().unwrap().count("POST /v1/reserve"), 0);

    let pack2 = PublishedPack::seal(
        r_pack2.first_pack_id,
        PackDomain::Metadata,
        Arc::new(make_pack_bytes(512, 0x44)),
    );
    let tail2 = Publication {
        packs: vec![pack2],
        objects: Vec::new(),
        inode_values: Vec::new(),
        signatures: Vec::new(),
        release_ordinals: None,
    };
    let root2 = ObjectId::for_bytes(b"root-2");
    let req2 = commit_req(
        br_id,
        Some(cid1),
        base_layer,
        root1,
        root2,
        profile,
        scope,
        0x22,
    );
    let out2 = handles
        .history
        .committer()
        .commit(Some(&tail2), stack_id, &req2, &[])
        .unwrap();
    assert!(matches!(out2, CommitOutcome::Committed { .. }));
    {
        let st = srv.state.lock().unwrap();
        assert_eq!(st.count("POST /v1/commit/fused-inline"), 2);
        assert_eq!(st.count("POST /v1/reserve"), 0);
        assert_eq!(st.last_fused_reserve_packs, Some(4096));
        assert_eq!(st.last_fused_reserve_ordinals, Some(0));
        assert_eq!(st.r2_puts, 0);
    }
    let r_ord3 = handles
        .storage
        .reserve(Reserve {
            packs: 0,
            ordinals: 16384,
        })
        .unwrap();
    assert_eq!(r_ord3.first_ordinal, 16385);
    assert_eq!(srv.state.lock().unwrap().count("POST /v1/reserve"), 0);
    handles.close();
}

#[test]
fn fresh_sync_skips_first_branch_snapshot_named_sync_and_clears_after_first_read() {
    let srv = MockSrv::start(true, 2 * 1024 * 1024);
    let cache = TempDir::new("fresh-sync");
    let sel = make_selection(&srv, cache.path());
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"fresh-sync-binding".to_vec(),
        cursor_key: [0x22; 32],
    };

    let writer = CloudflareHandles::create(&sel, StoragePolicy::default(), &cfg).unwrap();
    let _ = init_branch(&writer, 9);
    assert!(CloudflareHandles::local_catalog_has_branch(
        cache.path(),
        "inline-store",
        "proj-inline",
        "main"
    ));
    assert!(!CloudflareHandles::local_catalog_has_branch(
        cache.path(),
        "inline-store",
        "proj-inline",
        "missing-branch"
    ));
    assert!(!CloudflareHandles::local_catalog_has_branch(
        cache.path(),
        "inline-store",
        "missing-project",
        "main"
    ));
    writer.close();

    // Open fresh read-only handle (syncs inline in /v1/open).
    let reader = CloudflareHandles::open_read_only(&sel, &cfg.binding_key, cfg.cursor_key).unwrap();
    let syncs_before = srv.state.lock().unwrap().count("GET /v1/sync");
    let _ = reader
        .history
        .branch_snapshot_named(
            &HistoryName::new("proj-inline").unwrap(),
            &HistoryName::new("main").unwrap(),
        )
        .unwrap();
    let syncs_after_first = srv.state.lock().unwrap().count("GET /v1/sync");
    assert_eq!(
        syncs_after_first, syncs_before,
        "first branch_snapshot_named on freshly opened handle must skip redundant GET /v1/sync"
    );

    let _ = reader
        .history
        .branch_snapshot_named(
            &HistoryName::new("proj-inline").unwrap(),
            &HistoryName::new("main").unwrap(),
        )
        .unwrap();
    let syncs_after_second = srv.state.lock().unwrap().count("GET /v1/sync");
    assert_eq!(
        syncs_after_second,
        syncs_before + 1,
        "subsequent branch_snapshot_named must run GET /v1/sync to observe remote writes"
    );
    reader.close();
}

#[test]
fn inline_commit_falls_back_to_s3_when_over_limit_or_unadvertised() {
    // Case 1: Server advertises inline_pack_max_bytes = 256, pack is 512 bytes -> S3 PUT + /v1/commit/fused.
    let srv_small = MockSrv::start(true, 256);
    let cache1 = TempDir::new("fallback-size");
    let sel1 = make_selection(&srv_small, cache1.path());
    let cfg1 = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"fallback-size-key".to_vec(),
        cursor_key: [0x33; 32],
    };
    let h1 = CloudflareHandles::create(&sel1, StoragePolicy::default(), &cfg1).unwrap();
    let (stack1, base1, br1, scope1, profile1, gen1) = init_branch(&h1, 3);
    let r_pack = h1
        .storage
        .reserve(Reserve {
            packs: 4096,
            ordinals: 0,
        })
        .unwrap();
    let big_tail = Publication {
        packs: vec![PublishedPack::seal(
            r_pack.first_pack_id,
            PackDomain::Metadata,
            Arc::new(make_pack_bytes(512, 0x55)),
        )],
        objects: Vec::new(),
        inode_values: Vec::new(),
        signatures: Vec::new(),
        release_ordinals: None,
    };
    let req1 = commit_req(
        br1,
        None,
        base1,
        gen1,
        ObjectId::for_bytes(b"fb-root-1"),
        profile1,
        scope1,
        0x61,
    );
    assert!(matches!(
        h1.history
            .committer()
            .commit(Some(&big_tail), stack1, &req1, &[])
            .unwrap(),
        CommitOutcome::Committed { .. }
    ));
    {
        let st = srv_small.state.lock().unwrap();
        assert_eq!(st.count("POST /v1/commit/fused-inline"), 0);
        assert_eq!(st.count("POST /v1/commit/fused"), 1);
        assert_eq!(st.r2_puts, 1, "oversize pack must fall back to S3 PUT");
    }
    h1.close();

    // Case 2: Older Worker omits capabilities -> S3 PUT + /v1/commit/fused.
    let srv_old = MockSrv::start(false, 0);
    let cache2 = TempDir::new("fallback-old");
    let sel2 = make_selection(&srv_old, cache2.path());
    let cfg2 = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"fallback-old-key".to_vec(),
        cursor_key: [0x44; 32],
    };
    let h2 = CloudflareHandles::create(&sel2, StoragePolicy::default(), &cfg2).unwrap();
    let (stack2, base2, br2, scope2, profile2, gen2) = init_branch(&h2, 4);
    let r_pack2 = h2
        .storage
        .reserve(Reserve {
            packs: 4096,
            ordinals: 0,
        })
        .unwrap();
    let small_tail = Publication {
        packs: vec![PublishedPack::seal(
            r_pack2.first_pack_id,
            PackDomain::Metadata,
            Arc::new(make_pack_bytes(128, 0x66)),
        )],
        objects: Vec::new(),
        inode_values: Vec::new(),
        signatures: Vec::new(),
        release_ordinals: None,
    };
    let req2 = commit_req(
        br2,
        None,
        base2,
        gen2,
        ObjectId::for_bytes(b"fb-root-2"),
        profile2,
        scope2,
        0x62,
    );
    assert!(matches!(
        h2.history
            .committer()
            .commit(Some(&small_tail), stack2, &req2, &[])
            .unwrap(),
        CommitOutcome::Committed { .. }
    ));
    {
        let st = srv_old.state.lock().unwrap();
        assert_eq!(st.count("POST /v1/commit/fused-inline"), 0);
        assert_eq!(st.count("POST /v1/commit/fused"), 1);
        assert_eq!(st.r2_puts, 1, "older Worker must fall back to S3 PUT");
    }
    h2.close();
}

#[test]
fn reserve_partial_mismatch_preserves_other_pre_reserved_counter() {
    let srv = MockSrv::start(true, 2 * 1024 * 1024);
    let cache = TempDir::new("partial-reserve");
    let sel = make_selection(&srv, cache.path());
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"partial-reserve-key".to_vec(),
        cursor_key: [0x55; 32],
    };

    let h = CloudflareHandles::create(&sel, StoragePolicy::default(), &cfg).unwrap();
    // Request more ordinals than pre-reserved (16384), with packs = 0.
    // This MUST hit /v1/reserve once for ordinals WITHOUT wiping pre-reserved 4096 packs.
    let _ = h
        .storage
        .reserve(Reserve {
            packs: 0,
            ordinals: 20_000,
        })
        .unwrap();
    assert_eq!(srv.state.lock().unwrap().count("POST /v1/reserve"), 1);

    // Subsequent packs reservation MUST still be served from pre_reserved (0 extra /v1/reserve).
    let r_pack = h
        .storage
        .reserve(Reserve {
            packs: 4096,
            ordinals: 0,
        })
        .unwrap();
    assert_eq!(r_pack.first_pack_id, 1);
    assert_eq!(
        srv.state.lock().unwrap().count("POST /v1/reserve"),
        1,
        "partial ordinal mismatch must preserve remaining pre-reserved packs"
    );
    h.close();
}

#[test]
fn lane_hold_only_refills_exhausted_counters_without_discarding_reservations() {
    let srv = MockSrv::start(true, 2 * 1024 * 1024);
    let cache = TempDir::new("lane-hold-refill");
    let sel = make_selection(&srv, cache.path());
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"lane-hold-refill-key".to_vec(),
        cursor_key: [0x66; 32],
    };

    let h = CloudflareHandles::create(&sel, StoragePolicy::default(), &cfg).unwrap();
    // Initial open reserves (4096, 16384): DO next = (4097, 16385).
    // 1. Drain packs to 7 (1 <= rem_packs < 8), keeping rem_ordinals = 16384.
    let _ = h
        .storage
        .reserve(Reserve {
            packs: 4096 - 7,
            ordinals: 0,
        })
        .unwrap();
    {
        let lane = h.history.publish_lane().unwrap();
        drop(lane);
    }
    {
        let st = srv.state.lock().unwrap();
        assert_eq!(
            st.last_lane_hold_reserve, None,
            "lane/hold with 1 <= rem_packs < 8 must not request a reserve"
        );
        assert_eq!(st.next_pack_id, 4097);
        assert_eq!(st.next_ordinal, 16385);
    }

    // 2. Drain ordinals to 255 (1 <= rem_ordinals < 256), keeping rem_packs = 7.
    let _ = h
        .storage
        .reserve(Reserve {
            packs: 0,
            ordinals: 16384 - 255,
        })
        .unwrap();
    {
        let lane = h.history.publish_lane().unwrap();
        drop(lane);
    }
    {
        let st = srv.state.lock().unwrap();
        assert_eq!(
            st.last_lane_hold_reserve, None,
            "lane/hold with 1 <= rem_ordinals < 256 must not request a reserve"
        );
        assert_eq!(st.next_pack_id, 4097);
        assert_eq!(st.next_ordinal, 16385);
    }

    // 3. Exhaust ONLY packs (rem_packs == 0, rem_ordinals == 255).
    let _ = h
        .storage
        .reserve(Reserve {
            packs: 7,
            ordinals: 0,
        })
        .unwrap();
    {
        let lane = h.history.publish_lane().unwrap();
        drop(lane);
    }
    {
        let st = srv.state.lock().unwrap();
        assert_eq!(
            st.last_lane_hold_reserve,
            Some((4096, 0)),
            "lane/hold with rem_packs == 0 && rem_ordinals > 0 must request only packs"
        );
        assert_eq!(st.next_pack_id, 4097 + 4096);
        assert_eq!(st.next_ordinal, 16385);
    }

    // Verify all 4096 newly reserved packs and all 255 remaining ordinals are usable
    // with 0 extra /v1/reserve RTTs.
    let r_pack = h
        .storage
        .reserve(Reserve {
            packs: 4096,
            ordinals: 0,
        })
        .unwrap();
    assert_eq!(r_pack.first_pack_id, 4097);
    let r_ord = h
        .storage
        .reserve(Reserve {
            packs: 0,
            ordinals: 255,
        })
        .unwrap();
    assert_eq!(r_ord.first_ordinal, 16385 - 255);
    assert_eq!(srv.state.lock().unwrap().count("POST /v1/reserve"), 0);

    // 4. Exhaust both (rem_packs == 0, rem_ordinals == 0) -> requests (4096, 16384).
    {
        let lane = h.history.publish_lane().unwrap();
        drop(lane);
    }
    {
        let st = srv.state.lock().unwrap();
        assert_eq!(st.last_lane_hold_reserve, Some((4096, 16384)));
        assert_eq!(st.next_pack_id, 4097 + 4096 * 2);
        assert_eq!(st.next_ordinal, 16385 + 16384);
        assert_eq!(st.lane_hold_reserves, vec![(4096, 0), (4096, 16384)]);
    }
    h.close();
}

#[test]
fn commit_fused_retains_fresh_ordinal_block_with_release_ordinals_contiguous_and_disjoint() {
    // Case A: contiguous DO reply (tail merges with fresh 16,384-ordinal block).
    {
        let srv = MockSrv::start(true, 2 * 1024 * 1024);
        let cache = TempDir::new("reclaim-contiguous");
        let sel = make_selection(&srv, cache.path());
        let cfg = HistoryCatalogConfig {
            incarnation: 1,
            binding_key: b"reclaim-contig-key".to_vec(),
            cursor_key: [0x77; 32],
        };
        let h = CloudflareHandles::create(&sel, StoragePolicy::default(), &cfg).unwrap();
        let (stack_id, base_layer, br_id, scope, profile, gen_root) = init_branch(&h, 11);

        // Exhaust ONLY ordinals while keeping packs > 0 (rem_packs = 4095, rem_ordinals = 0).
        let r_pack = h
            .storage
            .reserve(Reserve {
                packs: 1,
                ordinals: 0,
            })
            .unwrap();
        let r_ord = h
            .storage
            .reserve(Reserve {
                packs: 0,
                ordinals: 16384,
            })
            .unwrap();
        // Simulate using 10 ordinals and returning trailing 16374 ordinals [11, 16385).
        let tail = Publication {
            packs: vec![PublishedPack::seal(
                r_pack.first_pack_id,
                PackDomain::Metadata,
                Arc::new(make_pack_bytes(256, 0x71)),
            )],
            objects: Vec::new(),
            inode_values: Vec::new(),
            signatures: Vec::new(),
            release_ordinals: Some((r_ord.first_ordinal + 10, 16384 - 10)),
        };
        let req = commit_req(
            br_id,
            None,
            base_layer,
            gen_root,
            ObjectId::for_bytes(b"contig-root"),
            profile,
            scope,
            0x71,
        );
        assert!(matches!(
            h.history
                .committer()
                .commit(Some(&tail), stack_id, &req, &[])
                .unwrap(),
            CommitOutcome::Committed { .. }
        ));
        {
            let st = srv.state.lock().unwrap();
            assert_eq!(st.last_fused_reserve_packs, Some(0));
            assert_eq!(st.last_fused_reserve_ordinals, Some(16384));
            assert_eq!(st.next_ordinal, 16385 + 16384);
        }
        // Merged range must be [11, 11 + 16374 + 16384) = 32758 ordinals with 0 /v1/reserve RTTs!
        let r_next = h
            .storage
            .reserve(Reserve {
                packs: 0,
                ordinals: 16374 + 16384,
            })
            .unwrap();
        assert_eq!(r_next.first_ordinal, r_ord.first_ordinal + 10);
        assert_eq!(srv.state.lock().unwrap().count("POST /v1/reserve"), 0);
        h.close();
    }

    // Case B: non-contiguous DO reply (intervening writer advances DO next_ordinal).
    // Tail must be safely skipped while the fresh 16,384-ordinal block is retained!
    {
        let srv = MockSrv::start(true, 2 * 1024 * 1024);
        let cache = TempDir::new("reclaim-disjoint");
        let sel = make_selection(&srv, cache.path());
        let cfg = HistoryCatalogConfig {
            incarnation: 1,
            binding_key: b"reclaim-disjoint-key".to_vec(),
            cursor_key: [0x88; 32],
        };
        let h = CloudflareHandles::create(&sel, StoragePolicy::default(), &cfg).unwrap();
        let (stack_id, base_layer, br_id, scope, profile, gen_root) = init_branch(&h, 12);

        let r_pack = h
            .storage
            .reserve(Reserve {
                packs: 1,
                ordinals: 0,
            })
            .unwrap();
        let r_ord = h
            .storage
            .reserve(Reserve {
                packs: 0,
                ordinals: 16384,
            })
            .unwrap();
        srv.state.lock().unwrap().ordinal_jump_before_fused_reserve = 500;
        let tail = Publication {
            packs: vec![PublishedPack::seal(
                r_pack.first_pack_id,
                PackDomain::Metadata,
                Arc::new(make_pack_bytes(256, 0x82)),
            )],
            objects: Vec::new(),
            inode_values: Vec::new(),
            signatures: Vec::new(),
            release_ordinals: Some((r_ord.first_ordinal + 10, 16384 - 10)),
        };
        let req = commit_req(
            br_id,
            None,
            base_layer,
            gen_root,
            ObjectId::for_bytes(b"disjoint-root"),
            profile,
            scope,
            0x82,
        );
        assert!(matches!(
            h.history
                .committer()
                .commit(Some(&tail), stack_id, &req, &[])
                .unwrap(),
            CommitOutcome::Committed { .. }
        ));
        {
            let st = srv.state.lock().unwrap();
            assert_eq!(st.last_fused_reserve_packs, Some(0));
            assert_eq!(st.last_fused_reserve_ordinals, Some(16384));
            assert_eq!(st.next_ordinal, 16385 + 500 + 16384);
        }
        // Retained fresh block must start at 16385 + 500 and hold 16384 ordinals (0 /v1/reserve RTTs).
        let r_next = h
            .storage
            .reserve(Reserve {
                packs: 0,
                ordinals: 16384,
            })
            .unwrap();
        assert_eq!(r_next.first_ordinal, 16385 + 500);
        assert_eq!(srv.state.lock().unwrap().count("POST /v1/reserve"), 0);
        h.close();
    }
}
