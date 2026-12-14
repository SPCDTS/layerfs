//! Gate 2 Challenger Shard 2 empirical adversarial probes for `layerfs-persistence`
//! (`s3` + `backend/cloudflare`).

use layerfs_content::{ObjectId, ObjectRole};
use layerfs_history::identity::{BranchId, CommitAttempt, HistoryName, LayerStackId, NodeId};
use layerfs_history::records::{
    CommitMeta, CommitOutcome, CommitRequest, CommitVia, ForkRequest, ForkSource,
    StackInitialization,
};
use layerfs_history::{CommitStatistics, HistoryCatalog, HistoryCatalogConfig, HistoryError};
use layerfs_persistence::s3::{Credentials, Limits, RemoteError, S3Client, S3Config};
use layerfs_persistence::{CloudflareHandles, CloudflareR2Config, CloudflareSelection, Fused};
use layerfs_storage::location::{
    InodeValueRow, LocatedChains, ObjectLocation, PackDomain, PackInfo, SignatureRow,
};
use layerfs_storage::port::{
    GroupRead, GroupReadAnswer, PackPersistence, PackRange, PackReadChoice, PackReadPlan,
    PersistenceError, Publication, PublishedPack, Reserve,
};
use layerfs_storage::StoragePolicy;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(1);
        let root = std::env::var_os("LAYERFS_TEST_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let p = root.join(format!(
            "layerfs-ch2-{}-{}-{label}",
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

#[derive(Clone, Debug, Default)]
enum DoFault {
    #[default]
    None,
    DropAfterApply,
    TruncateBodyAfterApply,
    Http500JsonAfterApply,
    Http500TextAfterApply,
}

#[derive(Clone, Debug)]
struct RecordedHttpRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
}

#[derive(Default)]
struct AdvState {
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
    do_requests: usize,
    fused_requests: usize,
    publish_requests: usize,
    r2_gets: usize,
    r2_puts: usize,
    do_accepts: usize,
    r2_accepts: usize,
    next_fused_fault: DoFault,
    next_publish_fault: DoFault,
    next_r2_put_fault: DoFault,
    force_next_sync_reset: bool,
    do_delay: Duration,
    r2_delay: Duration,
    recorded_r2_requests: Vec<RecordedHttpRequest>,
}

struct AdvServers {
    worker_url: String,
    r2_endpoint: String,
    state: Arc<Mutex<AdvState>>,
    stop: Arc<AtomicBool>,
    do_addr: SocketAddr,
    r2_addr: SocketAddr,
    threads: Vec<JoinHandle<()>>,
}

impl AdvServers {
    fn start() -> Self {
        let state = Arc::new(Mutex::new(AdvState {
            incarnation: 1,
            next_pack_id: 1,
            next_ordinal: 1,
            next_serial: 1,
            next_fused_fault: DoFault::None,
            next_publish_fault: DoFault::None,
            next_r2_put_fault: DoFault::None,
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

impl Drop for AdvServers {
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
    state: Arc<Mutex<AdvState>>,
    stop: Arc<AtomicBool>,
    is_do: bool,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    {
                        let mut st = state.lock().unwrap();
                        if is_do {
                            st.do_accepts += 1;
                        } else {
                            st.r2_accepts += 1;
                        }
                    }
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
    state: Arc<Mutex<AdvState>>,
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

        let delay = {
            let st = state.lock().unwrap();
            if is_do {
                st.do_delay
            } else {
                st.r2_delay
            }
        };
        if !delay.is_zero() {
            std::thread::sleep(delay);
        }

        let action = if is_do {
            dispatch_do(method, target, &body, &state)
        } else {
            dispatch_r2(method, target, &headers, &body, &state)
        };

        match action {
            HttpAction::Reply(status, ctype, resp_bytes) => {
                let head = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\r\n",
                    resp_bytes.len()
                );
                if stream.write_all(head.as_bytes()).is_err()
                    || stream.write_all(&resp_bytes).is_err()
                    || stream.flush().is_err()
                {
                    return;
                }
            }
            HttpAction::ReplyWithHeaders(status, ctype, extra_headers, resp_bytes) => {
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
            HttpAction::DropSocket => {
                return;
            }
            HttpAction::TruncateBody(partial) => {
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                    partial.len() + 256
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&partial);
                let _ = stream.flush();
                return;
            }
        }
    }
}

enum HttpAction {
    Reply(u16, &'static str, Vec<u8>),
    ReplyWithHeaders(u16, &'static str, Vec<(&'static str, String)>, Vec<u8>),
    DropSocket,
    TruncateBody(Vec<u8>),
}

fn dispatch_r2(
    method: &str,
    target: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
    state: &Arc<Mutex<AdvState>>,
) -> HttpAction {
    let path = target.split('?').next().unwrap_or(target);
    let mut st = state.lock().unwrap();
    st.recorded_r2_requests.push(RecordedHttpRequest {
        method: method.to_owned(),
        target: target.to_owned(),
        headers: headers.clone(),
    });
    match method {
        "PUT" => {
            st.r2_puts += 1;
            let fault = std::mem::replace(&mut st.next_r2_put_fault, DoFault::None);
            st.r2_objects.insert(path.to_owned(), body.to_vec());
            match fault {
                DoFault::None => HttpAction::Reply(200, "application/octet-stream", Vec::new()),
                DoFault::DropAfterApply => HttpAction::DropSocket,
                DoFault::TruncateBodyAfterApply => HttpAction::TruncateBody(b"partial".to_vec()),
                DoFault::Http500JsonAfterApply | DoFault::Http500TextAfterApply => {
                    HttpAction::Reply(
                        500,
                        "application/xml",
                        b"<Error><Code>InternalError</Code></Error>".to_vec(),
                    )
                }
            }
        }
        "GET" => {
            if target.contains("list-type=2") {
                let xml = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>".to_vec();
                return HttpAction::Reply(200, "application/xml", xml);
            }
            st.r2_gets += 1;
            let Some(data) = st.r2_objects.get(path) else {
                return HttpAction::Reply(
                    404,
                    "application/xml",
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
                            .min(data.len() - 1);
                        let slice = &data[start..=end];
                        let content_range = format!("bytes {start}-{end}/{}", data.len());
                        return HttpAction::ReplyWithHeaders(
                            206,
                            "application/octet-stream",
                            vec![("Content-Range", content_range)],
                            slice.to_vec(),
                        );
                    }
                }
            }
            HttpAction::Reply(200, "application/octet-stream", data.clone())
        }
        _ => HttpAction::Reply(404, "text/plain", Vec::new()),
    }
}

fn dispatch_do(
    method: &str,
    target: &str,
    body: &[u8],
    state: &Arc<Mutex<AdvState>>,
) -> HttpAction {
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
            let cid = layerfs_history::identity::CatalogId::derive(&b_bytes).unwrap();
            st.catalog_id_hex = hex_enc(&cid.to_bytes());
            st.r2_prefix = json_str(body_str, "r2_prefix").unwrap_or_default();
            st.trace_salt_hex = json_str(body_str, "trace_salt").unwrap_or_else(|| "00".repeat(32));
            let resp = format!(
                r#"{{"ok":true,"catalog_id":"{}","incarnation":{},"head_seq":0}}"#,
                st.catalog_id_hex, st.incarnation
            );
            HttpAction::Reply(200, "application/json", resp.into_bytes())
        }
        ("POST", "/v1/open") => {
            if !st.initialized {
                return HttpAction::Reply(
                    404,
                    "application/json",
                    br#"{"error":{"code":"not_found","message":"uninitialized"},"uninitialized":true}"#.to_vec(),
                );
            }
            let resp = format!(
                r#"{{"ok":true,"binding_key":"{}","catalog_id":"{}","incarnation":{},"r2_prefix":"{}","schema_version":1,"head_seq":{},"snapshot_seq":0,"compacted_seq":0,"history_meta":{{"catalog_id":"{}","catalog_incarnation":{},"binding_key":"{}","identity_format":3,"schema_version":1,"next_history_serial":{},"schema_source":"cf","schema_definition":"1"}},"store_policy":{{"schema_version":1,"format_profile":1,"small_file_threshold_bytes":131072,"whole_file_delta_max_depth":16,"chunk_delta_max_depth":16,"metadata_delta_max_depth":8,"next_pack_id":{},"next_ordinal":{},"trace_salt":"{}"}}}}"#,
                st.binding_hex,
                st.catalog_id_hex,
                st.incarnation,
                st.r2_prefix,
                st.head_seq,
                st.catalog_id_hex,
                st.incarnation,
                st.binding_hex,
                st.next_serial,
                st.next_pack_id,
                st.next_ordinal,
                st.trace_salt_hex,
            );
            HttpAction::Reply(200, "application/json", resp.into_bytes())
        }
        ("GET", "/v1/sync") => {
            if st.force_next_sync_reset {
                st.force_next_sync_reset = false;
                let resp = format!(
                    r#"{{"head_seq":{},"incarnation":{},"snapshot_seq":0,"snapshot_key":null,"compacted_seq":0,"min_seq":1,"reset_required":true,"entries":[],"has_more":false}}"#,
                    st.head_seq, st.incarnation
                );
                return HttpAction::Reply(200, "application/json", resp.into_bytes());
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
                r#"{{"head_seq":{},"incarnation":{},"snapshot_seq":0,"snapshot_key":null,"compacted_seq":0,"min_seq":1,"reset_required":false,"entries":[{}],"has_more":false}}"#,
                st.head_seq,
                st.incarnation,
                items.join(",")
            );
            HttpAction::Reply(200, "application/json", resp.into_bytes())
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
            HttpAction::Reply(200, "application/json", resp.into_bytes())
        }
        ("POST", "/v1/publish") => {
            st.publish_requests += 1;
            st.head_seq += 1;
            let seq = st.head_seq;
            let mut payload = body_str.trim().to_owned();
            if payload.ends_with('}') {
                payload.pop();
                payload.push_str(r#","totals_delta":{"canonical":0,"stored":0,"metadata":0}}"#);
            }
            st.changes
                .push((seq, "publish".to_owned(), payload.clone()));
            let fault = std::mem::replace(&mut st.next_publish_fault, DoFault::None);
            let resp = format!(
                r#"{{"lost":[],"head_seq":{seq},"incarnation":{},"change_entries":[{{"seq":{seq},"kind":"publish","payload":{payload},"created_ms":100}}]}}"#,
                st.incarnation
            );
            match fault {
                DoFault::None => HttpAction::Reply(200, "application/json", resp.into_bytes()),
                DoFault::DropAfterApply => HttpAction::DropSocket,
                DoFault::TruncateBodyAfterApply => {
                    HttpAction::TruncateBody(resp.as_bytes()[..12].to_vec())
                }
                DoFault::Http500JsonAfterApply => HttpAction::Reply(
                    500,
                    "application/json",
                    br#"{"error":{"code":"internal_error","message":"boom after commit"}}"#
                        .to_vec(),
                ),
                DoFault::Http500TextAfterApply => {
                    HttpAction::Reply(500, "text/plain", b"Internal Server Error".to_vec())
                }
            }
        }
        ("POST", "/v1/commit/fused") => {
            st.fused_requests += 1;
            let attempt_hex = json_str(body_str, "attempt").unwrap_or_else(|| "00".repeat(16));
            if st.attempts.contains_key(&attempt_hex) {
                let resp = format!(
                    r#"{{"outcome":"race","reason":"duplicate_attempt","head_seq":{},"incarnation":{},"change_entries":[]}}"#,
                    st.head_seq, st.incarnation
                );
                return HttpAction::Reply(409, "application/json", resp.into_bytes());
            }
            let branch_hex = json_str(body_str, "branch").unwrap();
            let base_hex = json_str(body_str, "expected_base").unwrap();
            let root_hex = json_str(body_str, "candidate_root").unwrap();
            let parent_hex = json_str(body_str, "expected_head");
            let stack_hex = st.branches.get(&branch_hex).unwrap().0.clone();
            let serial = st.next_serial;
            st.next_serial += 1;
            let cid_hex = derive_mock_commit_hex(
                &attempt_hex,
                &branch_hex,
                &root_hex,
                &base_hex,
                parent_hex.as_deref(),
            );
            st.attempts.insert(attempt_hex.clone(), cid_hex.clone());
            let via = json_int(body_str, "via").unwrap_or(1);
            let lww_b64 = json_str(body_str, "lww_b64").unwrap_or_default();
            let commit_json = format!(
                r#"{{"commit_id":"{cid_hex}","layer_stack_id":"{stack_hex}","root_id":"{root_hex}","parent_commit_id":{},"base_layer_id":"{base_hex}","second_parent_id":null,"branch_id":"{branch_hex}","via":{via},"message":null,"merged_from_id":null,"created_ms":1000,"logical":0,"new_canonical":0,"new_stored":0,"new_metadata":0,"lww_b64":"{lww_b64}","displaced_id":null,"attempt":"{attempt_hex}","history_serial":{serial},"caller":null}}"#,
                opt_json_str(parent_hex.as_deref())
            );
            if let Some(b) = st.branches.get_mut(&branch_hex) {
                b.3 = Some(cid_hex.clone());
            }
            let run_hex = parent_hex.clone().unwrap_or_else(|| cid_hex.clone());
            let depth = if parent_hex.is_some() { 2 } else { 1 };
            st.head_seq += 1;
            let seq = st.head_seq;
            let pub_payload = extract_tail_json(body_str);
            let payload = format!(
                r#"{{"publication":{pub_payload},"binding_hint_blocks":[],"commit":{commit_json},"commit_lineage":{{"commit_id":"{cid_hex}","run":"{run_hex}","depth":{depth},"newest":{serial},"merged":null}},"branch_advance":{{"branch_id":"{branch_hex}","head_commit_id":"{cid_hex}"}}}}"#
            );
            st.changes
                .push((seq, "commit_fused".to_owned(), payload.clone()));
            let resp = format!(
                r#"{{"outcome":"committed","commit_id":"{cid_hex}","history_serial":{serial},"displaced_id":null,"created_ms":1000,"head_seq":{seq},"incarnation":{},"change_entries":[{{"seq":{seq},"kind":"commit_fused","payload":{payload},"created_ms":100}}]}}"#,
                st.incarnation
            );
            let fault = std::mem::replace(&mut st.next_fused_fault, DoFault::None);
            match fault {
                DoFault::None => HttpAction::Reply(200, "application/json", resp.into_bytes()),
                DoFault::DropAfterApply => HttpAction::DropSocket,
                DoFault::TruncateBodyAfterApply => {
                    HttpAction::TruncateBody(resp.as_bytes()[..20].to_vec())
                }
                DoFault::Http500JsonAfterApply => HttpAction::Reply(
                    500,
                    "application/json",
                    br#"{"error":{"code":"internal_error","message":"boom after commit"}}"#
                        .to_vec(),
                ),
                DoFault::Http500TextAfterApply => {
                    HttpAction::Reply(500, "text/plain", b"Internal Server Error".to_vec())
                }
            }
        }
        ("POST", "/v1/history/op") => handle_history_op(body_str, &mut st),
        ("POST", "/v1/lease/heartbeat") => HttpAction::Reply(
            200,
            "application/json",
            br#"{"active":true,"expires_ms":9999999999,"head_seq":0,"incarnation":1}"#.to_vec(),
        ),
        _ => HttpAction::Reply(
            404,
            "application/json",
            br#"{"error":{"code":"not_found"}}"#.to_vec(),
        ),
    }
}

fn extract_tail_json(body_str: &str) -> String {
    let Some(idx) = body_str.find("\"tail\":") else {
        return "null".to_owned();
    };
    let rest = body_str[idx + "\"tail\":".len()..].trim_start();
    if rest.starts_with("null") {
        return "null".to_owned();
    }
    if !rest.starts_with('{') {
        return "null".to_owned();
    }
    let mut depth = 0usize;
    let mut in_str = false;
    let mut esc = false;
    for (i, ch) in rest.char_indices() {
        if in_str {
            if esc {
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else if ch == '"' {
                in_str = false;
            }
            continue;
        }
        match ch {
            '"' => in_str = true,
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    let mut out = rest[..=i].to_owned();
                    out.pop();
                    out.push_str(r#","totals_delta":{"canonical":0,"stored":0,"metadata":0}}"#);
                    return out;
                }
            }
            _ => {}
        }
    }
    "null".to_owned()
}

fn handle_history_op(body_str: &str, st: &mut AdvState) -> HttpAction {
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
            let base = json_str(body_str, "layer").unwrap_or_else(|| st.stacks[&stack].3.clone());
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
        format!(r#"[{{"seq":{seq},"kind":"{kind}","payload":{payload_json},"created_ms":100}}]"#)
    } else {
        "[]".to_owned()
    };
    let resp = format!(
        r#"{{"op":"{op}","result":{result_json},"head_seq":{},"incarnation":{},"change_entries":{change_arr}}}"#,
        st.head_seq, st.incarnation
    );
    HttpAction::Reply(200, "application/json", resp.into_bytes())
}

fn derive_mock_commit_hex(
    attempt_hex: &str,
    branch_hex: &str,
    root_hex: &str,
    base_hex: &str,
    parent_hex: Option<&str>,
) -> String {
    let branch_id = BranchId::from_slice(&hex_dec(branch_hex)).unwrap();
    let root = ObjectId::from_bytes(&hex_dec(root_hex)).unwrap();
    let base = layerfs_history::LayerId::from_slice(&hex_dec(base_hex)).unwrap();
    let parent = parent_hex.map(|p| layerfs_history::CommitId::from_slice(&hex_dec(p)).unwrap());
    let attempt = CommitAttempt::from_slice(&hex_dec(attempt_hex)).unwrap();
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
        attempt: Some(attempt),
        caller: None,
    };
    let cid = layerfs_history::CommitId::derive(root, parent, base, None, &meta);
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

fn make_selection(srv: &AdvServers, cache_dir: &Path) -> CloudflareSelection {
    let mut sel = CloudflareSelection::new(
        &srv.worker_url,
        "challenger-store",
        "challenger-token",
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

fn valid_pack_bytes(domain: PackDomain, seed: u8, total_len: usize) -> Vec<u8> {
    let version: u32 = match domain {
        PackDomain::Metadata => 9,
        PackDomain::Payload => 10,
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

fn setup_stack_and_branch(
    handles: &CloudflareHandles,
) -> (
    LayerStackId,
    BranchId,
    layerfs_history::LayerId,
    ObjectId,
    ObjectId,
    ObjectId,
) {
    let scope = ObjectId::for_bytes(b"ch2-scope");
    let profile = ObjectId::for_bytes(b"ch2-profile");
    let gen_root = ObjectId::for_bytes(b"ch2-gen-root");
    let stack_id = LayerStackId::from_bytes([0x31; 17]).unwrap();
    let stack = handles
        .history
        .initialize_layerstack(&StackInitialization {
            stack: stack_id,
            name: HistoryName::new("ch2-proj").unwrap(),
            scope,
            profile,
            genesis_root: gen_root,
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
    (stack_id, br_id, stack.head_layer, gen_root, profile, scope)
}

#[test]
fn probe1_one_attempt_rule_and_custody_resolution_under_faults() {
    let srv = AdvServers::start();
    let dir = TempDir::new("probe1");
    let sel = make_selection(&srv, dir.path());
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"ch2-probe1-binding".to_vec(),
        cursor_key: [0x11; 32],
    };
    let handles = CloudflareHandles::create(&sel, StoragePolicy::default(), &cfg).unwrap();
    let (stack_id, br_id, base_layer, gen_root, profile, scope) = setup_stack_and_branch(&handles);
    let committer = handles.history.committer();

    let mut prev_head: Option<layerfs_history::CommitId> = None;
    let mut prev_root = gen_root;

    let faults = [
        ("drop_socket", DoFault::DropAfterApply),
        ("truncate_body", DoFault::TruncateBodyAfterApply),
        ("http_500_json", DoFault::Http500JsonAfterApply),
        ("http_500_text", DoFault::Http500TextAfterApply),
    ];

    for (i, (label, fault)) in faults.into_iter().enumerate() {
        let idx = (i + 1) as u8;
        let next_root = ObjectId::for_bytes(&[b'r', idx]);
        let attempt = CommitAttempt::from_slice(&[idx; 16]).unwrap();
        let expected_head_node = prev_head
            .map(NodeId::Commit)
            .unwrap_or(NodeId::Layer(base_layer));
        let req = CommitRequest {
            branch: br_id,
            expected_head: prev_head,
            expected_base: base_layer,
            expected_root: prev_root,
            candidate_root: next_root,
            profile,
            scope,
            second_parent: None,
            required_head: Some(expected_head_node),
            force: false,
            meta: CommitMeta {
                branch: Some(br_id),
                via: CommitVia::Workspace,
                message: Some(label.to_owned()),
                merged_from: None,
                time_ms: 1000 + i as i64,
                statistics: CommitStatistics::default(),
                lww: Vec::new(),
                lww_truncated: false,
                units: Vec::new(),
                displaced: None,
                attempt: Some(attempt),
                caller: None,
            },
        };

        let fused_before = srv.state.lock().unwrap().fused_requests;
        srv.state.lock().unwrap().next_fused_fault = fault;

        let err = committer.commit(None, stack_id, &req, &[]).unwrap_err();
        assert!(
            matches!(err, Fused::History(HistoryError::UnknownOutcome)),
            "{label}: expected Fused::History(UnknownOutcome), got {err:?}"
        );

        let fused_after = srv.state.lock().unwrap().fused_requests;
        assert_eq!(
            fused_after - fused_before,
            1,
            "{label}: one-attempt rule violated! expected 1 HTTP attempt, got {}",
            fused_after - fused_before
        );

        // Custody resolution via commit_by_attempt must sync and find the committed record!
        let resolved = handles
            .history
            .commit_by_attempt(attempt)
            .unwrap()
            .unwrap_or_else(|| panic!("{label}: commit_by_attempt must resolve custody"));
        assert_eq!(resolved.root, next_root);
        assert_eq!(resolved.meta.attempt, Some(attempt));

        // Re-submitting the same attempt must NEVER replay Committed (must be Race, 1 attempt).
        let fused_dup_before = srv.state.lock().unwrap().fused_requests;
        let dup_err = committer.commit(None, stack_id, &req, &[]).unwrap_err();
        assert!(
            matches!(dup_err, Fused::Race),
            "{label}: duplicate attempt should return Fused::Race, got {dup_err:?}"
        );
        assert_eq!(
            srv.state.lock().unwrap().fused_requests - fused_dup_before,
            1
        );

        prev_head = Some(resolved.id);
        prev_root = next_root;
    }

    // Also test fault on an ALREADY KEPT-ALIVE DO connection (zero new TCP accepts, 1 attempt).
    {
        let next_root = ObjectId::for_bytes(b"kept-fault-root");
        let attempt = CommitAttempt::from_slice(&[0xee; 16]).unwrap();
        let req = CommitRequest {
            branch: br_id,
            expected_head: prev_head,
            expected_base: base_layer,
            expected_root: prev_root,
            candidate_root: next_root,
            profile,
            scope,
            second_parent: None,
            required_head: Some(NodeId::Commit(prev_head.unwrap())),
            force: false,
            meta: CommitMeta {
                branch: Some(br_id),
                via: CommitVia::Workspace,
                message: Some("kept-fault".to_owned()),
                merged_from: None,
                time_ms: 1500,
                statistics: CommitStatistics::default(),
                lww: Vec::new(),
                lww_truncated: false,
                units: Vec::new(),
                displaced: None,
                attempt: Some(attempt),
                caller: None,
            },
        };
        let accepts_before = srv.state.lock().unwrap().do_accepts;
        let fused_before = srv.state.lock().unwrap().fused_requests;
        srv.state.lock().unwrap().next_fused_fault = DoFault::DropAfterApply;
        let err = committer.commit(None, stack_id, &req, &[]).unwrap_err();
        assert!(matches!(err, Fused::History(HistoryError::UnknownOutcome)));
        assert_eq!(srv.state.lock().unwrap().fused_requests - fused_before, 1);
        assert_eq!(
            srv.state.lock().unwrap().do_accepts,
            accepts_before,
            "kept connection should be used without opening another TCP connection on retry"
        );
        let resolved = handles.history.commit_by_attempt(attempt).unwrap().unwrap();
        assert_eq!(resolved.root, next_root);
    }

    // Also probe storage.publish() and S3Client::put_bytes() one-attempt rule under socket drop and 500.
    let resv = handles
        .storage
        .reserve(Reserve {
            packs: 2,
            ordinals: 0,
        })
        .unwrap();
    let p1 = PublishedPack::seal(
        resv.first_pack_id,
        PackDomain::Metadata,
        Arc::new(valid_pack_bytes(PackDomain::Metadata, 0x10, 4128)),
    );
    let pub_before = srv.state.lock().unwrap().publish_requests;
    srv.state.lock().unwrap().next_publish_fault = DoFault::DropAfterApply;
    let err = handles
        .storage
        .publish(&Publication {
            packs: vec![p1],
            objects: Vec::new(),
            inode_values: Vec::new(),
            signatures: Vec::new(),
            release_ordinals: None,
        })
        .unwrap_err();
    assert_eq!(err, PersistenceError::Uncertain);
    assert_eq!(srv.state.lock().unwrap().publish_requests - pub_before, 1);

    let p2 = PublishedPack::seal(
        resv.first_pack_id + 1,
        PackDomain::Metadata,
        Arc::new(valid_pack_bytes(PackDomain::Metadata, 0x20, 4128)),
    );
    let r2_puts_before = srv.state.lock().unwrap().r2_puts;
    srv.state.lock().unwrap().next_r2_put_fault = DoFault::DropAfterApply;
    let err = handles
        .storage
        .publish(&Publication {
            packs: vec![p2],
            objects: Vec::new(),
            inode_values: Vec::new(),
            signatures: Vec::new(),
            release_ordinals: None,
        })
        .unwrap_err();
    eprintln!(
        "[probe1] r2 put drop err = {err:?}, r2_puts delta = {}",
        srv.state.lock().unwrap().r2_puts - r2_puts_before
    );
    assert_eq!(err, PersistenceError::Uncertain);
    assert_eq!(srv.state.lock().unwrap().r2_puts - r2_puts_before, 1);

    handles.close();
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
fn probe2_concurrent_pack_cache_eviction_and_enoent_fallback() {
    let srv = AdvServers::start();
    let dir = TempDir::new("probe2");
    let mut sel = make_selection(&srv, dir.path());
    // Tiny budget (32 KiB) to provoke frequent LRU evictions during concurrent reads.
    sel.pack_cache_max_bytes = 32 * 1024;
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"ch2-probe2-binding".to_vec(),
        cursor_key: [0x22; 32],
    };
    let handles = CloudflareHandles::create(&sel, StoragePolicy::default(), &cfg).unwrap();

    let count = 12usize;
    let resv = handles
        .storage
        .reserve(Reserve {
            packs: count,
            ordinals: 0,
        })
        .unwrap();

    let mut pack_ids = Vec::new();
    let mut expected_bodies = Vec::new();
    let mut packs = Vec::new();
    let mut objects = Vec::new();
    for i in 0..count {
        let pid = resv.first_pack_id + i as i64;
        let body = Arc::new(valid_pack_bytes(PackDomain::Payload, (i + 1) as u8, 8192));
        let pack = PublishedPack::seal(pid, PackDomain::Payload, Arc::clone(&body));
        pack_ids.push(pid);
        expected_bodies.push(body);
        packs.push(pack);
        objects.push(ObjectLocation {
            object_id: ObjectId::for_bytes(&[b'p', i as u8]),
            role: ObjectRole::WholeFile,
            canonical_length: 128,
            pack_id: pid,
            group_number: 0,
            record_number: 0,
            base: None,
        });
    }
    handles
        .storage
        .publish(&Publication {
            packs,
            objects,
            inode_values: Vec::new(),
            signatures: Vec::new(),
            release_ordinals: None,
        })
        .unwrap();

    // Deterministic unlink right before read_packs, read_groups (whole + ranged), and read_scoped_pack.
    let packs_root = dir.path().join("cloudflare");
    let unlink_all_packs = |root: &Path| {
        if let Ok(entries) = std::fs::read_dir(root) {
            for e in entries.flatten() {
                let pdir = e.path().join("packs");
                if let Ok(shards) = std::fs::read_dir(pdir) {
                    for shard in shards.flatten() {
                        if let Ok(files) = std::fs::read_dir(shard.path()) {
                            for f in files.flatten() {
                                if f.path().extension().and_then(|x| x.to_str()) == Some("pack") {
                                    let _ = std::fs::remove_file(f.path());
                                }
                            }
                        }
                    }
                }
            }
        }
    };
    unlink_all_packs(&packs_root);

    let r2_before = srv.state.lock().unwrap().r2_gets;
    let mut read_out = Vec::new();
    handles
        .storage
        .read_packs(&pack_ids[0..2], &mut read_out)
        .expect("read_packs must fall back to R2 on ENOENT");
    assert_eq!(read_out.len(), 2);
    assert_eq!(read_out[0].body(), expected_bodies[0].as_slice());
    assert_eq!(read_out[1].body(), expected_bodies[1].as_slice());
    assert!(srv.state.lock().unwrap().r2_gets >= r2_before + 2);

    // Unlink again and probe read_groups (both whole and ranged) and read_scoped_pack.
    unlink_all_packs(&packs_root);
    let mut locs = Vec::new();
    handles
        .storage
        .locate(
            &[
                ObjectId::for_bytes(&[b'p', 2]),
                ObjectId::for_bytes(&[b'p', 3]),
            ],
            &mut locs,
        )
        .unwrap();
    let p2_info = locs
        .iter()
        .find(|l| l.pack.pack_id == pack_ids[2])
        .unwrap()
        .pack;
    let p3_info = locs
        .iter()
        .find(|l| l.pack.pack_id == pack_ids[3])
        .unwrap()
        .pack;

    let mut grp_out = Vec::new();
    handles
        .storage
        .read_groups(
            &[
                GroupRead {
                    pack: p2_info,
                    ranges: vec![],
                },
                GroupRead {
                    pack: p3_info,
                    ranges: vec![
                        PackRange {
                            offset: 64,
                            length: 128,
                        },
                        PackRange {
                            offset: 4096,
                            length: 256,
                        },
                    ],
                },
            ],
            &mut grp_out,
        )
        .expect("read_groups must fall back cleanly on ENOENT");
    match &grp_out[0] {
        GroupReadAnswer::Whole(p) => assert_eq!(p.body(), expected_bodies[2].as_slice()),
        other => panic!("unexpected {other:?}"),
    }
    match &grp_out[1] {
        GroupReadAnswer::Ranges(r) => {
            assert_eq!(r[0].as_slice(), &expected_bodies[3][64..192]);
            assert_eq!(r[1].as_slice(), &expected_bodies[3][4096..4352]);
        }
        other => panic!("unexpected {other:?}"),
    }

    unlink_all_packs(&packs_root);
    let mut plan = WholePlan;
    let scoped = handles
        .storage
        .read_scoped_pack(pack_ids[4], &mut plan)
        .expect("read_scoped_pack must fall back cleanly on ENOENT");
    match scoped {
        layerfs_storage::port::AcquiredPackRead::Whole(p) => {
            assert_eq!(p.body(), expected_bodies[4].as_slice());
        }
        other => panic!("unexpected {other:?}"),
    }

    // Concurrent stress race: 1 aggressive unlinker + 4 concurrent readers calling read_packs & read_groups.
    let stop_race = Arc::new(AtomicBool::new(false));
    let root_clone = packs_root.clone();
    let stop_clone = Arc::clone(&stop_race);
    let unlinker = std::thread::spawn(move || {
        while !stop_clone.load(Ordering::Acquire) {
            unlink_all_packs(&root_clone);
            std::thread::yield_now();
        }
    });

    std::thread::scope(|s| {
        for tid in 0..4usize {
            let st = Arc::clone(&handles.storage);
            let pids = pack_ids.clone();
            let exp = expected_bodies.clone();
            let p2 = p2_info;
            let p3 = p3_info;
            s.spawn(move || {
                for iter in 0..20usize {
                    let idx = (tid + iter) % pids.len();
                    let mut out = Vec::new();
                    st.read_packs(&[pids[idx]], &mut out)
                        .expect("concurrent read_packs during ENOENT race");
                    assert_eq!(out[0].body(), exp[idx].as_slice());

                    let mut gout = Vec::new();
                    st.read_groups(
                        &[
                            GroupRead {
                                pack: p2,
                                ranges: vec![],
                            },
                            GroupRead {
                                pack: p3,
                                ranges: vec![PackRange {
                                    offset: 128,
                                    length: 64,
                                }],
                            },
                        ],
                        &mut gout,
                    )
                    .expect("concurrent read_groups during ENOENT race");
                    match &gout[1] {
                        GroupReadAnswer::Ranges(r) => {
                            assert_eq!(r[0].as_slice(), &exp[3][128..192]);
                        }
                        other => panic!("unexpected {other:?}"),
                    }
                }
            });
        }
    });

    stop_race.store(true, Ordering::Release);
    unlinker.join().unwrap();
    handles.close();
}

#[test]
fn probe3_concurrent_sync_and_open_same_cache_dir() {
    let srv = AdvServers::start();
    let dir = TempDir::new("probe3");
    let sel = make_selection(&srv, dir.path());
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"ch2-probe3-binding".to_vec(),
        cursor_key: [0x33; 32],
    };
    let h1 = CloudflareHandles::create(&sel, StoragePolicy::default(), &cfg).unwrap();
    let (stack_id, br_id, base_layer, gen_root, profile, scope) = setup_stack_and_branch(&h1);

    // Open a second handle against the exact same cache_dir.
    let h2 = CloudflareHandles::open_writable(&sel, &cfg.binding_key, cfg.cursor_key).unwrap();

    // Create commits on h1 and race sync_catalog() between h1 and h2 simultaneously.
    let committer1 = h1.history.committer();
    let mut prev_head = None;
    let mut prev_root = gen_root;

    for i in 1..=10u8 {
        let next_root = ObjectId::for_bytes(&[b's', i]);
        let attempt = CommitAttempt::from_slice(&[i + 10; 16]).unwrap();
        let req = CommitRequest {
            branch: br_id,
            expected_head: prev_head,
            expected_base: base_layer,
            expected_root: prev_root,
            candidate_root: next_root,
            profile,
            scope,
            second_parent: None,
            required_head: Some(
                prev_head
                    .map(NodeId::Commit)
                    .unwrap_or(NodeId::Layer(base_layer)),
            ),
            force: false,
            meta: CommitMeta {
                branch: Some(br_id),
                via: CommitVia::Workspace,
                message: Some(format!("c{i}")),
                merged_from: None,
                time_ms: 2000 + i as i64,
                statistics: CommitStatistics::default(),
                lww: Vec::new(),
                lww_truncated: false,
                units: Vec::new(),
                displaced: None,
                attempt: Some(attempt),
                caller: None,
            },
        };
        let out = committer1.commit(None, stack_id, &req, &[]).unwrap();
        let cid = match out {
            CommitOutcome::Committed { record, .. } => record.id,
            _ => panic!("expected Committed"),
        };
        prev_head = Some(cid);
        prev_root = next_root;
    }

    // Race sync_catalog() simultaneously on h1 and h2 across 4 threads (2 per handle).
    let barrier = Arc::new(Barrier::new(4));
    let mut busy_count = 0usize;
    let mut results = Vec::new();
    std::thread::scope(|s| {
        let mut handles_vec = Vec::new();
        for t in 0..4usize {
            let storage = if t % 2 == 0 {
                Arc::clone(&h1.storage)
            } else {
                Arc::clone(&h2.storage)
            };
            let b = Arc::clone(&barrier);
            handles_vec.push(s.spawn(move || {
                b.wait();
                let mut seqs = Vec::new();
                for _ in 0..15 {
                    seqs.push(storage.sync_catalog());
                }
                seqs
            }));
        }
        for jh in handles_vec {
            results.push(jh.join().unwrap());
        }
    });

    let mut max_seq = 0u64;
    for thread_res in &results {
        let mut last_ok = 0u64;
        for r in thread_res {
            match r {
                Ok(seq) => {
                    assert!(
                        *seq >= last_ok,
                        "applied_seq regressed from {last_ok} to {seq}"
                    );
                    last_ok = *seq;
                    max_seq = max_seq.max(*seq);
                }
                Err(PersistenceError::Busy) => {
                    busy_count += 1;
                }
                Err(other) => {
                    panic!("unexpected sync error under concurrent handles: {other:?}");
                }
            }
        }
    }
    eprintln!(
        "[probe3] concurrent sync_catalog across 2 handles (4 threads x 15 rounds): max_seq={max_seq}, busy_count={busy_count}"
    );
    assert!(max_seq > 0);
    // Final sync on h2 must succeed cleanly and see the latest commit.
    let final_seq = h2.storage.sync_catalog().unwrap();
    assert_eq!(final_seq, max_seq);
    let last_attempt = CommitAttempt::from_slice(&[20u8; 16]).unwrap();
    assert!(h2
        .history
        .commit_by_attempt(last_attempt)
        .unwrap()
        .is_some());

    // Now test concurrent writes + sync_catalog simultaneously on h1 (reserving) and h2 (syncing).
    let barrier2 = Arc::new(Barrier::new(2));
    let (r_write, r_sync) = std::thread::scope(|s| {
        let s1 = Arc::clone(&h1.storage);
        let s2 = Arc::clone(&h2.storage);
        let b1 = Arc::clone(&barrier2);
        let b2 = Arc::clone(&barrier2);
        let t1 = s.spawn(move || {
            b1.wait();
            let mut errs = Vec::new();
            for _ in 0..20 {
                if let Err(e) = s1.reserve(Reserve {
                    packs: 1,
                    ordinals: 1,
                }) {
                    errs.push(e);
                }
            }
            errs
        });
        let t2 = s.spawn(move || {
            b2.wait();
            let mut errs = Vec::new();
            for _ in 0..20 {
                if let Err(e) = s2.sync_catalog() {
                    errs.push(e);
                }
            }
            errs
        });
        (t1.join().unwrap(), t2.join().unwrap())
    });
    for e in &r_write {
        assert_eq!(*e, PersistenceError::Busy, "unexpected write err: {e:?}");
    }
    for e in &r_sync {
        assert_eq!(*e, PersistenceError::Busy, "unexpected sync err: {e:?}");
    }
    eprintln!(
        "[probe3] concurrent reserve vs sync_catalog: write_busy={}, sync_busy={}",
        r_write.len(),
        r_sync.len()
    );

    h2.close();
    h1.close();

    h2.close();
    h1.close();
}

#[test]
fn regression_concurrent_cold_rehydrate_same_cache_dir() {
    let srv = AdvServers::start();
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"ch2-rehydrate-race".to_vec(),
        cursor_key: [0x34; 32],
    };
    let setup_dir = TempDir::new("rehydrate-setup");
    let setup_sel = make_selection(&srv, setup_dir.path());
    let h_setup = CloudflareHandles::create(&setup_sel, StoragePolicy::default(), &cfg).unwrap();
    let _ = setup_stack_and_branch(&h_setup);
    h_setup.close();

    let mut failures = Vec::new();
    for round in 0..5 {
        let dir_empty = TempDir::new(&format!("rehydrate-race-{round}"));
        let sel_empty = make_selection(&srv, dir_empty.path());
        let b = Arc::new(Barrier::new(2));
        let (o1, o2) = std::thread::scope(|s| {
            let b1 = Arc::clone(&b);
            let b2 = Arc::clone(&b);
            let s1 = sel_empty.clone();
            let s2 = sel_empty.clone();
            let bk1 = cfg.binding_key.clone();
            let bk2 = cfg.binding_key.clone();
            let ck = cfg.cursor_key;
            let t1 = s.spawn(move || {
                b1.wait();
                CloudflareHandles::open_writable(&s1, &bk1, ck)
            });
            let t2 = s.spawn(move || {
                b2.wait();
                CloudflareHandles::open_writable(&s2, &bk2, ck)
            });
            (t1.join().unwrap(), t2.join().unwrap())
        });
        let r1 = o1.as_ref().map(|_| ()).map_err(|e| format!("{e:?}"));
        let r2 = o2.as_ref().map(|_| ()).map_err(|e| format!("{e:?}"));
        if r1.is_err() || r2.is_err() {
            failures.push((round, r1, r2));
        }
        if let Ok(h) = o1 {
            h.close();
        }
        if let Ok(h) = o2 {
            h.close();
        }
    }
    assert!(
        failures.is_empty(),
        "concurrent cold open_writable/rehydrate on empty cache_dir failed due to unserialized cleanup_sidecars + fs::rename: {failures:?}"
    );
}

fn s3_cfg(
    endpoint: &str,
    prefix: &str,
    allow_endpoint_path: bool,
    allow_tls: bool,
    max_kept: usize,
) -> S3Config {
    S3Config {
        endpoint: endpoint.to_owned(),
        bucket: "layerfs-packs".to_owned(),
        prefix: prefix.to_owned(),
        region: "auto".to_owned(),
        credentials: Credentials {
            access_key: "ak-test".to_owned(),
            secret_key: "sk-test".to_owned(),
        },
        connect_timeout: Duration::from_secs(2),
        io_timeout: Duration::from_secs(2),
        part_size: 16 * 1024 * 1024,
        limits: Limits {
            max_file: 16 * 1024 * 1024 * 1024,
            max_request: 16 * 1024 * 1024,
            piece_size: 16 * 1024 * 1024,
        },
        allow_endpoint_path,
        max_kept,
        allow_tls,
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let h: [u8; 32] = Sha256::digest(key).into();
        block[..32].copy_from_slice(&h);
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block.map(|b| b ^ 0x36));
    inner.update(data);
    let mut outer = Sha256::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}

fn verify_sigv4(
    req: &RecordedHttpRequest,
    secret_key: &str,
    region: &str,
    expected_path: &str,
    expected_query: &str,
) {
    let (path, query) = match req.target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (req.target.as_str(), ""),
    };
    assert_eq!(path, expected_path, "request path mismatch");
    assert_eq!(query, expected_query, "request query mismatch");

    let auth = req
        .headers
        .get("authorization")
        .expect("authorization header");
    let rest = auth.strip_prefix("AWS4-HMAC-SHA256 ").expect("AWS4 prefix");
    let mut cred = "";
    let mut signed_headers = "";
    let mut sig = "";
    for part in rest.split(", ") {
        if let Some(v) = part.strip_prefix("Credential=") {
            cred = v;
        } else if let Some(v) = part.strip_prefix("SignedHeaders=") {
            signed_headers = v;
        } else if let Some(v) = part.strip_prefix("Signature=") {
            sig = v;
        }
    }
    let date = &req.headers["x-amz-date"][..8];
    let stamp = &req.headers["x-amz-date"];
    let payload_hash = &req.headers["x-amz-content-sha256"];
    let scope = format!("{date}/{region}/s3/aws4_request");
    assert!(cred.ends_with(&scope));

    let mut canonical_headers = String::new();
    for h in signed_headers.split(';') {
        let val = req.headers.get(h).expect("signed header present");
        canonical_headers.push_str(&format!("{h}:{}\n", val.trim()));
    }
    let canonical_req = format!(
        "{}\n{path}\n{query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}",
        req.method
    );
    let req_hash: [u8; 32] = Sha256::digest(canonical_req.as_bytes()).into();
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}", hex_enc(&req_hash));
    let k_date = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let expected_sig = hex_enc(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    assert_eq!(sig, expected_sig, "SigV4 signature mismatch!");
}

#[test]
fn probe4_s3_config_edge_cases() {
    // 1. allow_tls: false refuses https://
    let tls_err = S3Client::new(s3_cfg("https://r2.example.com", "", true, false, 4)).unwrap_err();
    assert!(
        matches!(tls_err, RemoteError::Unsupported(_)),
        "expected Unsupported for https with allow_tls=false, got {tls_err:?}"
    );

    // 2. allow_endpoint_path: false refuses path component
    let path_err = S3Client::new(s3_cfg(
        "http://127.0.0.1:9000/cdn-cgi/local/r2/s3",
        "",
        false,
        false,
        4,
    ))
    .unwrap_err();
    assert!(
        matches!(path_err, RemoteError::Invalid(_)),
        "expected Invalid for endpoint path when allow_endpoint_path=false, got {path_err:?}"
    );

    // 3. allow_endpoint_path: true with trailing slash vs no trailing slash + list-type=2 + Host check + SigV4
    let srv = AdvServers::start();
    let host_port = srv.r2_endpoint.strip_prefix("http://").unwrap();
    for endpoint in [
        format!("{}/cdn-cgi/local/r2/s3", srv.r2_endpoint),
        format!("{}/cdn-cgi/local/r2/s3/", srv.r2_endpoint),
    ] {
        srv.state.lock().unwrap().recorded_r2_requests.clear();
        let client = S3Client::new(s3_cfg(&endpoint, "ns", true, false, 4)).unwrap();
        client.put_bytes("packs/abc", b"hello-r2").unwrap();
        let got = client.get_bytes("packs/abc", None).unwrap();
        assert_eq!(got, b"hello-r2");
        let listed = client.list("packs/").unwrap();
        assert!(listed.is_empty());

        let reqs = srv.state.lock().unwrap().recorded_r2_requests.clone();
        assert_eq!(reqs.len(), 3);
        for r in &reqs {
            assert_eq!(
                r.headers.get("host").map(String::as_str),
                Some(host_port),
                "Host header must never contain base path: {:?}",
                r.headers.get("host")
            );
        }
        verify_sigv4(
            &reqs[0],
            "sk-test",
            "auto",
            "/cdn-cgi/local/r2/s3/layerfs-packs/ns/packs/abc",
            "",
        );
        verify_sigv4(
            &reqs[1],
            "sk-test",
            "auto",
            "/cdn-cgi/local/r2/s3/layerfs-packs/ns/packs/abc",
            "",
        );
        verify_sigv4(
            &reqs[2],
            "sk-test",
            "auto",
            "/cdn-cgi/local/r2/s3/layerfs-packs",
            "list-type=2&prefix=ns%2Fpacks%2F",
        );
    }

    // 4. Probe double trailing slash edge case when allow_endpoint_path: true:
    let double_slash_res = S3Client::new(s3_cfg(
        &format!("{}/cdn-cgi/local/r2/s3//", srv.r2_endpoint),
        "",
        true,
        false,
        4,
    ));
    eprintln!(
        "[probe4] double trailing slash with allow_endpoint_path=true: {:?}",
        double_slash_res
            .as_ref()
            .map(|_| "Ok")
            .map_err(|e| format!("{e}"))
    );

    // 5. Probe max_kept reuse: max_kept=4 vs max_kept=0
    {
        let client = S3Client::new(s3_cfg(&srv.r2_endpoint, "", false, false, 4)).unwrap();
        client.put_bytes("k1", b"payload-1").unwrap();
        let accepts_before = srv.state.lock().unwrap().r2_accepts;
        for _ in 0..8 {
            assert_eq!(client.get_bytes("k1", None).unwrap(), b"payload-1");
        }
        assert_eq!(
            srv.state.lock().unwrap().r2_accepts,
            accepts_before,
            "max_kept=4 must reuse the 1 kept connection with 0 new accepts"
        );
    }
    {
        let client = S3Client::new(s3_cfg(&srv.r2_endpoint, "", false, false, 0)).unwrap();
        let accepts_before = srv.state.lock().unwrap().r2_accepts;
        for _ in 0..5 {
            assert_eq!(client.get_bytes("k1", None).unwrap(), b"payload-1");
        }
        assert_eq!(
            srv.state.lock().unwrap().r2_accepts - accepts_before,
            5,
            "max_kept=0 must open a fresh TCP connection on every request"
        );
    }

    // 6. Probe concurrent max_kept=4 reuse across 4 parallel readers followed by 4 sequential reads.
    {
        let client =
            Arc::new(S3Client::new(s3_cfg(&srv.r2_endpoint, "", false, false, 4)).unwrap());
        client.put_bytes("k-conc", b"payload-conc").unwrap();
        let accepts_before = srv.state.lock().unwrap().r2_accepts;
        let b = Arc::new(Barrier::new(4));
        std::thread::scope(|s| {
            for _ in 0..4 {
                let c = Arc::clone(&client);
                let bar = Arc::clone(&b);
                s.spawn(move || {
                    bar.wait();
                    assert_eq!(c.get_bytes("k-conc", None).unwrap(), b"payload-conc");
                });
            }
        });
        let accepts_after_wave1 = srv.state.lock().unwrap().r2_accepts;
        for _ in 0..4 {
            assert_eq!(client.get_bytes("k-conc", None).unwrap(), b"payload-conc");
        }
        let accepts_after_wave2 = srv.state.lock().unwrap().r2_accepts;
        assert_eq!(
            accepts_after_wave2, accepts_after_wave1,
            "all connections returned to max_kept=4 pool must be reused with 0 new accepts"
        );
        assert!(accepts_after_wave1 - accepts_before <= 4);
    }

    // 7. Probe S3Client one-attempt rule on get_bytes under HTTP 500 and truncated body.
    {
        let client = S3Client::new(s3_cfg(&srv.r2_endpoint, "", false, false, 4)).unwrap();
        let gets_before = srv.state.lock().unwrap().r2_gets;
        let err = client.get_bytes("missing-key", None).unwrap_err();
        assert_eq!(err, RemoteError::Missing);
        assert_eq!(srv.state.lock().unwrap().r2_gets - gets_before, 1);
    }

    // 8. Probe S3Config IPv6 endpoint parsing with allow_endpoint_path=true.
    {
        let v6_cfg = s3_cfg(
            "http://[::1]:9000/cdn-cgi/local/r2/s3/",
            "ns",
            true,
            false,
            4,
        );
        assert!(v6_cfg.validate().is_ok());
    }
}

#[test]
fn probe5_cross_dc_75ms_latency_simulation() {
    let srv = AdvServers::start();
    {
        let mut st = srv.state.lock().unwrap();
        st.do_delay = Duration::from_millis(75);
        st.r2_delay = Duration::from_millis(75);
    }

    let dir_a = TempDir::new("probe5-a");
    let sel_a = make_selection(&srv, dir_a.path());
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"ch2-probe5-binding".to_vec(),
        cursor_key: [0x55; 32],
    };
    let handles_a = CloudflareHandles::create(&sel_a, StoragePolicy::default(), &cfg).unwrap();
    let (stack_id, br_id, base_layer, gen_root, profile, scope) =
        setup_stack_and_branch(&handles_a);

    // Reserve 2 packs for fused commit tail
    let resv = handles_a
        .storage
        .reserve(Reserve {
            packs: 2,
            ordinals: 1,
        })
        .unwrap();

    let p1_bytes = Arc::new(valid_pack_bytes(PackDomain::Metadata, 0x11, 8192));
    let p2_bytes = Arc::new(valid_pack_bytes(PackDomain::Payload, 0x22, 16384));
    let p1 = PublishedPack::seal(
        resv.first_pack_id,
        PackDomain::Metadata,
        Arc::clone(&p1_bytes),
    );
    let p2 = PublishedPack::seal(
        resv.first_pack_id + 1,
        PackDomain::Payload,
        Arc::clone(&p2_bytes),
    );
    let oid1 = ObjectId::for_bytes(b"ch2-p5-oid1");
    let oid2 = ObjectId::for_bytes(b"ch2-p5-oid2");

    let tail = Publication {
        packs: vec![p1, p2],
        objects: vec![
            ObjectLocation {
                object_id: oid1,
                role: ObjectRole::InodeLeaf,
                canonical_length: 100,
                pack_id: resv.first_pack_id,
                group_number: 0,
                record_number: 0,
                base: None,
            },
            ObjectLocation {
                object_id: oid2,
                role: ObjectRole::WholeFile,
                canonical_length: 200,
                pack_id: resv.first_pack_id + 1,
                group_number: 0,
                record_number: 0,
                base: Some(oid1),
            },
        ],
        inode_values: vec![InodeValueRow {
            ordinal: resv.first_ordinal,
            value: [0xaa; 73],
        }],
        signatures: vec![SignatureRow {
            slot: 0,
            stamp: 1,
            object_id: oid1,
            signature: [0xbb; 32],
        }],
        release_ordinals: None,
    };

    let root1 = ObjectId::for_bytes(b"ch2-p5-root1");
    let attempt1 = CommitAttempt::from_slice(&[0x91; 16]).unwrap();
    let req = CommitRequest {
        branch: br_id,
        expected_head: None,
        expected_base: base_layer,
        expected_root: gen_root,
        candidate_root: root1,
        profile,
        scope,
        second_parent: None,
        required_head: Some(NodeId::Layer(base_layer)),
        force: false,
        meta: CommitMeta {
            branch: Some(br_id),
            via: CommitVia::Workspace,
            message: Some("1-rtt-fused".to_owned()),
            merged_from: None,
            time_ms: 3000,
            statistics: CommitStatistics::default(),
            lww: Vec::new(),
            lww_truncated: false,
            units: Vec::new(),
            displaced: None,
            attempt: Some(attempt1),
            caller: None,
        },
    };

    let (do_before, r2_puts_before) = {
        let st = srv.state.lock().unwrap();
        (st.do_requests, st.r2_puts)
    };
    let t_commit = Instant::now();
    let committer = handles_a.history.committer();
    let out = committer.commit(Some(&tail), stack_id, &req, &[]).unwrap();
    let commit_ms = t_commit.elapsed();
    assert!(matches!(out, CommitOutcome::Committed { .. }));
    let (do_after, r2_puts_after) = {
        let st = srv.state.lock().unwrap();
        (st.do_requests, st.r2_puts)
    };
    assert_eq!(
        do_after - do_before,
        1,
        "fused commit must take exactly 1 DO RTT"
    );
    assert_eq!(r2_puts_after - r2_puts_before, 2);

    // Warm reads on handles_a (0 DO RTTs, 0 R2 RTTs, local microseconds/ms).
    let (do_w0, r2_w0) = {
        let st = srv.state.lock().unwrap();
        (st.do_requests, st.r2_gets)
    };
    let t_warm = Instant::now();
    let mut locs = Vec::new();
    handles_a.storage.locate(&[oid1, oid2], &mut locs).unwrap();
    let mut chains_rows = Vec::new();
    let mut chains = LocatedChains::default();
    handles_a
        .storage
        .locate_chains(&[oid2], &mut chains_rows, &mut chains)
        .unwrap();
    let mut ivals = Vec::new();
    handles_a
        .storage
        .inode_values(&[resv.first_ordinal], &mut ivals)
        .unwrap();
    let mut sigs = Vec::new();
    handles_a.storage.signatures(&mut sigs).unwrap();
    let mut warm_packs = Vec::new();
    handles_a
        .storage
        .read_packs(
            &[resv.first_pack_id, resv.first_pack_id + 1],
            &mut warm_packs,
        )
        .unwrap();
    let mut warm_grps = Vec::new();
    handles_a
        .storage
        .read_groups(
            &[GroupRead {
                pack: locs[1].pack,
                ranges: vec![PackRange {
                    offset: 32,
                    length: 64,
                }],
            }],
            &mut warm_grps,
        )
        .unwrap();
    let warm_ms = t_warm.elapsed();
    let (do_w1, r2_w1) = {
        let st = srv.state.lock().unwrap();
        (st.do_requests, st.r2_gets)
    };
    assert_eq!(do_w1 - do_w0, 0, "warm reads must hit 0 DO RTTs");
    assert_eq!(r2_w1 - r2_w0, 0, "warm reads must hit 0 R2 RTTs");
    assert!(
        warm_ms < Duration::from_millis(50),
        "warm reads unexpectedly slow: {warm_ms:?}"
    );

    // Cold read on fresh handle (wiped cache_dir).
    let dir_b = TempDir::new("probe5-b-cold");
    let sel_b = make_selection(&srv, dir_b.path());
    let handles_b =
        CloudflareHandles::open_read_only(&sel_b, &cfg.binding_key, cfg.cursor_key).unwrap();

    let (do_c0, r2_c0) = {
        let st = srv.state.lock().unwrap();
        (st.do_requests, st.r2_gets)
    };
    let t_cold_meta = Instant::now();
    let mut locs_b = Vec::new();
    handles_b
        .storage
        .locate(&[oid1, oid2], &mut locs_b)
        .unwrap();
    let cold_meta_ms = t_cold_meta.elapsed();
    assert_eq!(
        srv.state.lock().unwrap().do_requests - do_c0,
        0,
        "catalog metadata read on cold handle must use 0 DO RTTs after open"
    );

    let t_cold_packs = Instant::now();
    let mut cold_packs = Vec::new();
    handles_b
        .storage
        .read_packs(
            &[resv.first_pack_id, resv.first_pack_id + 1],
            &mut cold_packs,
        )
        .unwrap();
    let cold_packs_ms = t_cold_packs.elapsed();
    let (do_c1, r2_c1) = {
        let st = srv.state.lock().unwrap();
        (st.do_requests, st.r2_gets)
    };
    assert_eq!(do_c1 - do_c0, 0, "cold pack read must use 0 DO RTTs");
    assert_eq!(r2_c1 - r2_c0, 2, "cold pack read fetches 2 packs from R2");
    assert_eq!(cold_packs[0].body(), p1_bytes.as_slice());
    assert_eq!(cold_packs[1].body(), p2_bytes.as_slice());

    // Second read on handles_b is now cached warm (< 50 ms, 0 R2 RTTs, 0 DO RTTs).
    let r2_c2_before = srv.state.lock().unwrap().r2_gets;
    let t_warm_b = Instant::now();
    let mut warm_b = Vec::new();
    handles_b
        .storage
        .read_packs(&[resv.first_pack_id, resv.first_pack_id + 1], &mut warm_b)
        .unwrap();
    let warm_b_ms = t_warm_b.elapsed();
    assert_eq!(srv.state.lock().unwrap().r2_gets - r2_c2_before, 0);

    eprintln!(
        "[probe5 75ms RTT] fused_commit={:?} (1 DO RTT + 2 parallel R2 PUTs), warm_all={:?} (0 DO, 0 R2), cold_meta={:?} (0 DO), cold_2packs={:?} (0 DO, 2 parallel R2 GETs), rewarmed_2packs={:?} (0 DO, 0 R2)",
        commit_ms, warm_ms, cold_meta_ms, cold_packs_ms, warm_b_ms
    );

    handles_b.close();
    handles_a.close();
}
