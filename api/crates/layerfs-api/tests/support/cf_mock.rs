//! Minimal in-process HTTP/1.1 mock Cloudflare Worker + R2 server for
//! `workspace.resume` API/daemon regression tests.
#![allow(dead_code)]
use layerfs_history::identity::{CatalogId, CommitId, LayerId};
use layerfs_history::records::CommitMeta;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

#[derive(Default)]
pub struct MockState {
    pub initialized: bool,
    pub expected_token: String,
    pub extra_token: Option<String>,
    pub server_version: String,
    pub schema_version: i64,
    pub open_delay: Duration,
    pub lease_active: bool,
    pub lease_http_status: u16,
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
    pub changes: Vec<(u64, String, String)>,
    pub r2_objects: BTreeMap<String, Vec<u8>>,
    pub stacks: BTreeMap<String, (String, String, String, String, String)>,
    pub branches: BTreeMap<String, (String, String, String, Option<String>)>,
    pub scope_alloc: BTreeMap<String, i64>,
    pub init_calls: usize,
    pub open_calls: usize,
    pub lease_heartbeats: usize,
    pub lease_releases: usize,
    pub r2_gets: usize,
    pub r2_puts: usize,
    pub do_requests: usize,
}

pub struct MockCloudflare {
    pub worker_url: String,
    pub r2_endpoint: String,
    pub state: Arc<Mutex<MockState>>,
    stop: Arc<AtomicBool>,
    do_addr: SocketAddr,
    r2_addr: SocketAddr,
    threads: Vec<JoinHandle<()>>,
}

impl MockCloudflare {
    pub fn start(expected_token: &str) -> Self {
        let state = Arc::new(Mutex::new(MockState {
            expected_token: expected_token.to_owned(),
            server_version: "layerfs-cf/1".to_owned(),
            schema_version: 1,
            lease_active: true,
            lease_http_status: 200,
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

    pub fn store_url(&self, store_key: &str, bucket: &str, prefix: &str) -> String {
        let mut url = format!(
            "cloudflare+{}?r2={}&bucket={bucket}",
            self.worker_url, self.r2_endpoint
        );
        if !prefix.is_empty() {
            url.push_str(&format!("&prefix={prefix}"));
        }
        url.push_str(&format!("&store={store_key}"));
        url
    }
}

impl Drop for MockCloudflare {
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
                    std::thread::sleep(Duration::from_millis(2));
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

        let (status, ctype, extra_hdrs, resp_bytes) = if is_do {
            dispatch_do(method, target, &headers, &body, &state)
        } else {
            dispatch_r2(method, target, &headers, &body, &state)
        };
        if status >= 400 && !target.contains("v1/open") {
            eprintln!(
                "cf_mock {} {} -> {} ({})",
                method,
                target,
                status,
                String::from_utf8_lossy(&resp_bytes)
            );
        }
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
            if target.contains("list-type=2") {
                return (
                    200,
                    "application/xml",
                    vec![],
                    b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><Name>layerfs-packs</Name><KeyCount>0</KeyCount><MaxKeys>1</MaxKeys><IsTruncated>false</IsTruncated></ListBucketResult>".to_vec(),
                );
            }
            st.r2_gets += 1;
            let Some(data) = st.r2_objects.get(path) else {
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
                        let start: usize = s.parse().unwrap_or(0);
                        let end: usize = e.parse().unwrap_or(data.len().saturating_sub(1));
                        let slice = &data[start..=end.min(data.len() - 1)];
                        return (206, "application/octet-stream", vec![], slice.to_vec());
                    }
                }
            }
            (200, "application/octet-stream", vec![], data.clone())
        }
        "HEAD" => match st.r2_objects.get(path) {
            Some(data) => (
                200,
                "application/octet-stream",
                vec![("Content-Length", data.len().to_string())],
                Vec::new(),
            ),
            None => (404, "application/xml", vec![], Vec::new()),
        },
        _ => (405, "text/plain", vec![], Vec::new()),
    }
}

fn dispatch_do(
    method: &str,
    target: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
    state: &Arc<Mutex<MockState>>,
) -> (u16, &'static str, Vec<(&'static str, String)>, Vec<u8>) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let v1_path = path.find("/v1/").map(|i| &path[i..]).unwrap_or(path);
    let body_str = std::str::from_utf8(body).unwrap_or("{}");

    let (expected_token, extra_token, delay, server_version, schema_version) = {
        let mut st = state.lock().unwrap();
        st.do_requests += 1;
        (
            st.expected_token.clone(),
            st.extra_token.clone(),
            st.open_delay,
            st.server_version.clone(),
            st.schema_version,
        )
    };
    if !delay.is_zero() {
        std::thread::sleep(delay);
    }

    let auth = headers
        .get("authorization")
        .map(String::as_str)
        .unwrap_or("");
    let want_auth = format!("Bearer {expected_token}");
    let want_extra = extra_token.map(|t| format!("Bearer {t}"));
    if auth != want_auth && want_extra.as_deref() != Some(auth) {
        return (
            401,
            "application/json",
            vec![],
            br#"{"error":{"code":"unauthorized","message":"invalid bearer token"}}"#.to_vec(),
        );
    }

    let mut st = state.lock().unwrap();
    let hdrs = vec![("X-LayerFS-Server-Version", server_version.clone())];

    match (method, v1_path) {
        ("GET", "/v1/health") => {
            let resp = format!(
                r#"{{"ok":true,"server_version":"{server_version}","initialized":{},"schema_version":{schema_version},"incarnation":{}}}"#,
                st.initialized, st.incarnation
            );
            (200, "application/json", hdrs, resp.into_bytes())
        }
        ("POST", "/v1/init") => {
            st.init_calls += 1;
            if st.initialized {
                return (
                    409,
                    "application/json",
                    hdrs,
                    br#"{"error":{"code":"exists","message":"store is already initialized"}}"#
                        .to_vec(),
                );
            }
            st.initialized = true;
            st.binding_hex = json_str(body_str, "binding_key").unwrap_or_default();
            let b_bytes = hex_dec(&st.binding_hex);
            let cid = CatalogId::derive(&b_bytes).unwrap();
            st.catalog_id_hex = hex_enc(&cid.to_bytes());
            st.r2_prefix = json_str(body_str, "r2_prefix").unwrap_or_default();
            st.trace_salt_hex = json_str(body_str, "trace_salt").unwrap_or_else(|| "00".repeat(32));
            let resp = format!(
                r#"{{"ok":true,"server_version":"{server_version}","catalog_id":"{}","incarnation":{},"head_seq":0}}"#,
                st.catalog_id_hex, st.incarnation
            );
            (200, "application/json", hdrs, resp.into_bytes())
        }
        ("POST", "/v1/open") => {
            st.open_calls += 1;
            if let Some(req_prefix) = json_str(body_str, "r2_prefix") {
                if st.initialized && !st.r2_prefix.is_empty() && st.r2_prefix != req_prefix {
                    return (
                        409,
                        "application/json",
                        hdrs,
                        br#"{"error":{"code":"r2_prefix_mismatch","message":"r2_prefix mismatch with initialized store"}}"#.to_vec(),
                    );
                }
            }
            if !st.initialized {
                let resp = format!(
                    r#"{{"error":{{"code":"not_found","message":"uninitialized"}},"uninitialized":true,"initialized":false,"server_version":"{server_version}","schema_version":{schema_version}}}"#
                );
                return (404, "application/json", hdrs, resp.into_bytes());
            }
            let resp = format!(
                r#"{{"ok":true,"server_version":"{server_version}","binding_key":"{}","catalog_id":"{}","incarnation":{},"r2_prefix":"{}","schema_version":{schema_version},"head_seq":{},"snapshot_seq":{},"compacted_seq":{},"history_meta":{{"catalog_id":"{}","catalog_incarnation":{},"binding_key":"{}","identity_format":3,"schema_version":{schema_version},"next_history_serial":{},"schema_source":"cf","schema_definition":"1"}},"store_policy":{{"schema_version":{schema_version},"format_profile":1,"small_file_threshold_bytes":{},"whole_file_delta_max_depth":{},"chunk_delta_max_depth":{},"metadata_delta_max_depth":{},"next_pack_id":{},"next_ordinal":{},"trace_salt":"{}"}}}}"#,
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
            (200, "application/json", hdrs, resp.into_bytes())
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
            (200, "application/x-ndjson", hdrs, out.into_bytes())
        }
        ("GET", "/v1/sync") => {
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
            (200, "application/json", hdrs, resp.into_bytes())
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
            (200, "application/json", hdrs, resp.into_bytes())
        }
        ("POST", "/v1/publish") => {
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
            (200, "application/json", hdrs, resp.into_bytes())
        }
        ("POST", "/v1/lane/hold") => {
            let tok = format!("lane-{}", st.do_requests);
            let resp = format!(
                r#"{{"owner_token":"{tok}","expires_ms":9999999999,"unmoved":true,"head_seq":{},"incarnation":{},"change_entries":[]}}"#,
                st.head_seq, st.incarnation
            );
            (200, "application/json", hdrs, resp.into_bytes())
        }
        ("POST", "/v1/lane/pass") => {
            let resp = format!(
                r#"{{"ok":true,"released":true,"head_seq":{},"incarnation":{},"change_entries":[]}}"#,
                st.head_seq, st.incarnation
            );
            (200, "application/json", hdrs, resp.into_bytes())
        }
        ("POST", "/v1/commit/fused") => {
            use layerfs_protocol::sdk::SdkValue;
            let req_val = layerfs_home::json::parse(body_str).unwrap_or(SdkValue::Null);
            let branch_hex = req_val.get_text("branch").unwrap().to_owned();
            let base_hex = req_val.get_text("expected_base").unwrap().to_owned();
            let root_hex = req_val.get_text("candidate_root").unwrap().to_owned();
            let parent_hex = req_val.get_text("expected_head").map(str::to_owned);
            let stack_hex = st.branches.get(&branch_hex).unwrap().0.clone();
            let serial = st.next_serial;
            st.next_serial += 1;

            let meta = req_val.get("meta");
            let via = meta.and_then(|m| m.get_int("via")).unwrap_or(1);
            let time_ms = meta.and_then(|m| m.get_int("time_ms")).unwrap_or(1000);
            let msg = meta.and_then(|m| m.get_text("message")).map(str::to_owned);
            let caller = meta.and_then(|m| m.get_text("caller")).map(str::to_owned);
            let lww_b64 = meta
                .and_then(|m| m.get_text("lww_b64"))
                .unwrap_or("")
                .to_owned();
            let attempt_hex = meta
                .and_then(|m| m.get_text("attempt"))
                .unwrap_or("00000000000000000000000000000000")
                .to_owned();

            let cid_hex = derive_mock_commit_hex_with(
                &branch_hex,
                &root_hex,
                &base_hex,
                parent_hex.as_deref(),
                msg.as_deref(),
                caller.as_deref(),
                &attempt_hex,
                time_ms,
                via,
            );
            let commit_val = SdkValue::map([
                ("commit_id", SdkValue::text(&cid_hex)),
                ("layer_stack_id", SdkValue::text(&stack_hex)),
                ("root_id", SdkValue::text(&root_hex)),
                ("parent_commit_id", SdkValue::opt_text(parent_hex.clone())),
                ("base_layer_id", SdkValue::text(&base_hex)),
                ("second_parent_id", SdkValue::Null),
                ("branch_id", SdkValue::text(&branch_hex)),
                ("via", SdkValue::Int(via)),
                ("message", SdkValue::opt_text(msg)),
                ("merged_from_id", SdkValue::Null),
                ("created_ms", SdkValue::Int(time_ms)),
                ("logical", SdkValue::Int(0)),
                ("new_canonical", SdkValue::Int(0)),
                ("new_stored", SdkValue::Int(0)),
                ("new_metadata", SdkValue::Int(0)),
                ("lww_b64", SdkValue::text(&lww_b64)),
                ("displaced_id", SdkValue::Null),
                ("attempt", SdkValue::text(&attempt_hex)),
                ("history_serial", SdkValue::Int(serial)),
                ("caller", SdkValue::opt_text(caller)),
            ]);
            let pub_val = match req_val.get("tail") {
                Some(SdkValue::Map(entries)) => {
                    let mut out = entries.clone();
                    out.push((
                        "totals_delta".to_owned(),
                        SdkValue::map([
                            ("canonical", SdkValue::Int(0)),
                            ("stored", SdkValue::Int(0)),
                            ("metadata", SdkValue::Int(0)),
                        ]),
                    ));
                    SdkValue::Map(out)
                }
                _ => SdkValue::Null,
            };
            let hints_val = match req_val.get("binding_hint_blocks") {
                Some(SdkValue::List(items)) => SdkValue::List(
                    items
                        .iter()
                        .enumerate()
                        .map(|(i, item)| {
                            let grp = item.get_int("grp").unwrap_or(0);
                            let body_b64 = item.get_text("body_b64").unwrap_or("");
                            SdkValue::map([
                                ("grp", SdkValue::Int(grp)),
                                ("seq", SdkValue::Int(i as i64)),
                                ("body_b64", SdkValue::text(body_b64)),
                            ])
                        })
                        .collect(),
                ),
                _ => SdkValue::List(Vec::new()),
            };
            if let Some(b) = st.branches.get_mut(&branch_hex) {
                b.3 = Some(cid_hex.clone());
            }
            let run_hex = parent_hex.clone().unwrap_or_else(|| cid_hex.clone());
            let depth = if parent_hex.is_some() { 2 } else { 1 };
            st.head_seq += 1;
            let seq = st.head_seq;
            let payload = layerfs_home::json::print(&SdkValue::map([
                ("publication", pub_val),
                ("binding_hint_blocks", hints_val),
                ("commit", commit_val),
                (
                    "commit_lineage",
                    SdkValue::map([
                        ("commit_id", SdkValue::text(&cid_hex)),
                        ("run", SdkValue::text(&run_hex)),
                        ("depth", SdkValue::Int(depth)),
                        ("newest", SdkValue::Int(serial)),
                        ("merged", SdkValue::Null),
                    ]),
                ),
                (
                    "branch_advance",
                    SdkValue::map([
                        ("branch_id", SdkValue::text(&branch_hex)),
                        ("head_commit_id", SdkValue::text(&cid_hex)),
                    ]),
                ),
            ]));
            st.changes
                .push((seq, "commit_fused".to_owned(), payload.clone()));
            let resp = format!(
                r#"{{"outcome":"committed","commit_id":"{cid_hex}","history_serial":{serial},"displaced_id":null,"created_ms":{time_ms},"head_seq":{seq},"incarnation":{},"change_entries":[{{"seq":{seq},"kind":"commit_fused","payload":{payload},"created_ms":100}}]}}"#,
                st.incarnation
            );
            (200, "application/json", hdrs, resp.into_bytes())
        }
        ("POST", "/v1/history/op") => handle_history_op(body_str, &mut st, hdrs),
        ("POST", "/v1/lease/heartbeat") => {
            if body_str.contains("\"release\":true") {
                st.lease_releases += 1;
                return (
                    200,
                    "application/json",
                    hdrs,
                    br#"{"active":false,"expires_ms":0,"head_seq":0,"incarnation":1}"#.to_vec(),
                );
            }
            st.lease_heartbeats += 1;
            if st.lease_http_status != 200 {
                let code = st.lease_http_status;
                return (
                    code,
                    "application/json",
                    hdrs,
                    br#"{"error":{"code":"lease_failed","message":"simulated lease rejection"}}"#
                        .to_vec(),
                );
            }
            if !st.lease_active {
                return (
                    200,
                    "application/json",
                    hdrs,
                    br#"{"active":false,"expires_ms":0,"head_seq":0,"incarnation":1}"#.to_vec(),
                );
            }
            (
                200,
                "application/json",
                hdrs,
                br#"{"active":true,"expires_ms":9999999999,"head_seq":0,"incarnation":1}"#.to_vec(),
            )
        }
        _ => (
            404,
            "application/json",
            hdrs,
            br#"{"error":{"code":"not_found"}}"#.to_vec(),
        ),
    }
}

fn handle_history_op(
    body_str: &str,
    st: &mut MockState,
    hdrs: Vec<(&'static str, String)>,
) -> (u16, &'static str, Vec<(&'static str, String)>, Vec<u8>) {
    let op = json_str(body_str, "op").unwrap_or_default();
    let (result_json, change_kind, payload_json) = match op.as_str() {
        "initialize_layerstack" => {
            let stack = json_str(body_str, "stack").unwrap();
            let name = json_str(body_str, "name").unwrap();
            if st.stacks.values().any(|(sname, ..)| sname == &name) {
                return (
                    409,
                    "application/json",
                    hdrs,
                    format!(
                        r#"{{"error":{{"code":"name_taken","message":"project name already taken","holder_kind":"project","name":"{name}","state":"live","source":"store"}},"holder_kind":"project","name":"{name}","state":"live","source":"store"}}"#
                    )
                    .into_bytes(),
                );
            }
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
            let ensure = body_str.contains(r#""ensure":true"#);
            if let Some((existing_bid, (_, _, existing_base, existing_head))) = st
                .branches
                .iter()
                .find(|(_, (bstack, bname, _, _))| bstack == &stack && bname == &name)
            {
                if ensure && existing_bid == &branch {
                    let s = &st.stacks[&stack];
                    let head_json = match existing_head {
                        Some(h) => format!(r#""{h}""#),
                        None => "null".to_owned(),
                    };
                    let snap = format!(
                        r#"{{"branch":{{"id":"{existing_bid}","stack":"{stack}","name":"{name}","base_layer":"{existing_base}","head_commit":{head_json},"forked_from":"{existing_base}"}},"stack":{{"id":"{stack}","name":"{}","scope":"{}","profile":"{}","head_layer":"{}"}}}}"#,
                        s.0, s.1, s.2, s.3
                    );
                    (
                        format!(r#"{{"existing":true,"snapshot":{snap}}}"#),
                        None,
                        "{}".to_owned(),
                    )
                } else {
                    return (
                        409,
                        "application/json",
                        hdrs,
                        format!(
                            r#"{{"error":{{"code":"name_taken","message":"branch name already taken","holder_kind":"branch","name":"{name}","state":"live","source":"store"}},"holder_kind":"branch","name":"{name}","state":"live","source":"store"}}"#
                        )
                        .into_bytes(),
                    );
                }
            } else {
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
                    format!(r#"{{"existing":false,"snapshot":{snap}}}"#),
                    Some("fork"),
                    format!(r#"{{"snapshot":{snap}}}"#),
                )
            }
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
    (200, "application/json", hdrs, resp.into_bytes())
}

#[allow(clippy::too_many_arguments)]
fn derive_mock_commit_hex_with(
    branch_hex: &str,
    root_hex: &str,
    base_hex: &str,
    parent_hex: Option<&str>,
    message: Option<&str>,
    caller: Option<&str>,
    attempt_hex: &str,
    time_ms: i64,
    via: i64,
) -> String {
    let branch_id = layerfs_history::identity::BranchId::from_slice(&hex_dec(branch_hex)).unwrap();
    let root = layerfs_content::ObjectId::from_bytes(&hex_dec(root_hex)).unwrap();
    let base = LayerId::from_slice(&hex_dec(base_hex)).unwrap();
    let parent = parent_hex.map(|p| CommitId::from_slice(&hex_dec(p)).unwrap());
    let attempt = Some(layerfs_history::CommitAttempt::from_slice(&hex_dec(attempt_hex)).unwrap());
    let via = match via {
        0 => layerfs_history::records::CommitVia::Files,
        _ => layerfs_history::records::CommitVia::Workspace,
    };
    let meta = CommitMeta {
        branch: Some(branch_id),
        via,
        message: message.map(str::to_owned),
        merged_from: None,
        time_ms,
        statistics: layerfs_history::CommitStatistics::default(),
        lww: Vec::new(),
        lww_truncated: false,
        units: Vec::new(),
        displaced: None,
        attempt,
        caller: caller.map(str::to_owned),
    };
    let cid = CommitId::derive(root, parent, base, None, &meta);
    hex_enc(cid.as_slice())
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
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_dec(hex: &str) -> Vec<u8> {
    hex.as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
