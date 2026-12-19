//! Regression, query-plan, round-trip counter, and two-size scaling tests for
//! the Cloudflare local SQLite catalog replica, codecs, and `DoClient`.
use layerfs_content::ObjectId;
use layerfs_history::records::{
    CommitMeta, CommitRequest, CommitStatistics, CommitVia, ForkRequest, ForkSource,
    StackInitialization,
};
use layerfs_history::{
    BranchId, CatalogId, CommitAttempt, CommitId, HistoryCatalog, HistoryCatalogConfig,
    HistoryName, LayerId, LayerStackId, NodeId,
};
use layerfs_persistence::internals::cloudflare::{b64_roundtrip, json_roundtrip};
use layerfs_persistence::{CloudflareHandles, CloudflareR2Config, CloudflareSelection, Fused};
use layerfs_storage::location::LocatedChains;
use layerfs_storage::port::acquisition::Acquisition;
use layerfs_storage::port::{PackPersistence, PersistenceError, Reserve};
use layerfs_storage::StoragePolicy;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

struct TempDir(std::path::PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(1);
        let p = std::env::temp_dir().join(format!(
            "layerfs-cf-perf-{}-{}-{label}",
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

#[derive(Default)]
struct MockState {
    accepts: usize,
    counts: BTreeMap<String, usize>,
    last_open_has_since_seq: Option<u64>,
    omit_inline_sync: bool,
    force_inline_has_more: bool,
    force_inline_reset: bool,
    drop_next_open: bool,
    binding_hex: String,
    catalog_id_hex: String,
    r2_prefix: String,
    trace_salt_hex: String,
    head_seq: u64,
    snapshot_seq: u64,
    changes: Vec<(u64, String, String)>,
    snapshot_rows: Vec<String>,
    next_serial: i64,
    next_pack_id: i64,
    next_ordinal: u64,
    active_lane_token: Option<String>,
    force_next_fused_race: bool,
    serve_gzip_snapshot: Option<Vec<u8>>,
    last_snapshot_accept_gzip: bool,
    stack_id_hex: String,
    stack_name: String,
    genesis_layer_hex: String,
    genesis_root_hex: String,
}

impl MockState {
    fn count(&self, key: &str) -> usize {
        self.counts.get(key).copied().unwrap_or(0)
    }
    fn reset_counts(&mut self) {
        self.counts.clear();
        self.accepts = 0;
        self.last_open_has_since_seq = None;
    }
}

struct MockDo {
    port: u16,
    state: Arc<Mutex<MockState>>,
    stop: Arc<AtomicBool>,
}

impl MockDo {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let state = Arc::new(Mutex::new(MockState {
            next_serial: 1,
            next_pack_id: 1,
            next_ordinal: 1,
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
                        st_bg.lock().unwrap().accepts += 1;
                        let st_conn = Arc::clone(&st_bg);
                        std::thread::spawn(move || {
                            let mut reader = BufReader::new(stream.try_clone().unwrap());
                            while let Some(req) = read_req(&mut reader) {
                                let reply = handle_req(
                                    &req.method,
                                    &req.target,
                                    &req.headers,
                                    &req.body,
                                    &st_conn,
                                );
                                let Some(bytes) = reply else {
                                    break;
                                };
                                if stream.write_all(&bytes).is_err() || stream.flush().is_err() {
                                    break;
                                }
                            }
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self { port, state, stop }
    }
}

impl Drop for MockDo {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

struct ParsedReq {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn read_req(reader: &mut BufReader<std::net::TcpStream>) -> Option<ParsedReq> {
    let mut first = String::new();
    if reader.read_line(&mut first).ok()? == 0 {
        return None;
    }
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_owned();
    let target = parts.next()?.to_owned();
    let mut len = 0usize;
    let mut headers = BTreeMap::new();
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
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body).ok()?;
    Some(ParsedReq {
        method,
        target,
        headers,
        body,
    })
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

fn handle_req(
    method: &str,
    target: &str,
    req_headers: &BTreeMap<String, String>,
    body: &[u8],
    state: &Arc<Mutex<MockState>>,
) -> Option<Vec<u8>> {
    let v1 = target.find("/v1/").map(|i| &target[i..]).unwrap_or(target);
    let path_only = v1.split('?').next().unwrap_or(v1);
    let body_str = std::str::from_utf8(body).unwrap_or("{}");
    let mut st = state.lock().unwrap();
    *st.counts
        .entry(format!("{method} {path_only}"))
        .or_insert(0) += 1;
    let mut extra_resp_hdr = String::new();

    let (status, ct, resp_body) = match (method, path_only) {
        ("POST", "/v1/init") => {
            st.binding_hex = json_str_field(body_str, "binding_key").unwrap_or_default();
            let b = hex_dec(&st.binding_hex);
            st.catalog_id_hex = hex_enc(&CatalogId::derive(&b).unwrap().to_bytes());
            st.r2_prefix = json_str_field(body_str, "r2_prefix").unwrap_or_default();
            st.trace_salt_hex =
                json_str_field(body_str, "trace_salt").unwrap_or_else(|| "11".repeat(32));
            (
                "200 OK",
                "application/json",
                format!(
                    r#"{{"ok":true,"catalog_id":"{}","incarnation":1,"head_seq":0}}"#,
                    st.catalog_id_hex
                )
                .into_bytes(),
            )
        }
        ("POST", "/v1/open") => {
            if st.drop_next_open {
                st.drop_next_open = false;
                return None;
            }
            let since_seq = json_u64_field(body_str, "since_seq");
            st.last_open_has_since_seq = since_seq;
            let sync_field = match since_seq {
                Some(since) if !st.omit_inline_sync => {
                    if st.force_inline_reset {
                        format!(
                            r#","sync":{{"reset_required":true,"min_seq":{},"entries":[],"has_more":false}}"#,
                            st.head_seq + 1
                        )
                    } else {
                        let matching: Vec<&(u64, String, String)> =
                            st.changes.iter().filter(|(s, _, _)| *s > since).collect();
                        let (slice, has_more) = if st.force_inline_has_more && matching.len() > 1 {
                            (&matching[..1], true)
                        } else {
                            (matching.as_slice(), false)
                        };
                        let entries_json: Vec<String> = slice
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
                _ => String::new(),
            };
            (
                "200 OK",
                "application/json",
                format!(
                    r#"{{"ok":true,"binding_key":"{}","catalog_id":"{}","incarnation":1,"r2_prefix":"{}","schema_version":1,"head_seq":{},"snapshot_seq":{},"compacted_seq":0,"history_meta":{{"catalog_id":"{}","catalog_incarnation":1,"binding_key":"{}","identity_format":3,"schema_version":1,"next_history_serial":{},"schema_source":"cf","schema_definition":"1"}},"store_policy":{{"schema_version":1,"format_profile":1,"small_file_threshold_bytes":131072,"whole_file_delta_max_depth":16,"chunk_delta_max_depth":16,"metadata_delta_max_depth":8,"next_pack_id":1,"next_ordinal":1,"trace_salt":"{}"}}{sync_field}}}"#,
                    st.binding_hex,
                    st.catalog_id_hex,
                    st.r2_prefix,
                    st.head_seq,
                    st.snapshot_seq,
                    st.catalog_id_hex,
                    st.binding_hex,
                    st.next_serial,
                    st.trace_salt_hex,
                )
                .into_bytes(),
            )
        }
        ("GET", "/v1/sync") => {
            let after = v1
                .split("after_seq=")
                .nth(1)
                .and_then(|s| s.split('&').next())
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0);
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
                    r#"{{"head_seq":{},"incarnation":1,"snapshot_seq":{},"compacted_seq":0,"reset_required":false,"entries":[{}],"has_more":false}}"#,
                    st.head_seq,
                    st.snapshot_seq,
                    entries.join(",")
                )
                .into_bytes(),
            )
        }
        ("GET", "/v1/snapshot") => {
            let accepts_gz = req_headers
                .get("accept-encoding")
                .is_some_and(|v| v.contains("gzip"));
            st.last_snapshot_accept_gzip = accepts_gz;
            if let (true, Some(gz_bytes)) = (accepts_gz, st.serve_gzip_snapshot.clone()) {
                extra_resp_hdr.push_str("Content-Encoding: gzip\r\n");
                ("200 OK", "application/x-ndjson", gz_bytes)
            } else {
                let mut out = format!(
                    "{{\"type\":\"header\",\"snapshot_seq\":{},\"schema_version\":1}}\n",
                    st.snapshot_seq
                );
                out.push_str(&format!(
                    "{{\"type\":\"row\",\"table\":\"store_policy\",\"row\":{{\"schema_version\":1,\"format_profile\":1,\"small_file_threshold_bytes\":131072,\"whole_file_delta_max_depth\":16,\"chunk_delta_max_depth\":16,\"metadata_delta_max_depth\":8,\"next_pack_id\":1,\"next_ordinal\":1,\"trace_salt\":\"{}\"}}}}\n",
                    st.trace_salt_hex
                ));
                out.push_str(&format!(
                    "{{\"type\":\"row\",\"table\":\"history_meta\",\"row\":{{\"catalog_id\":\"{}\",\"catalog_incarnation\":1,\"binding_key\":\"{}\",\"identity_format\":3,\"schema_version\":1,\"next_history_serial\":{},\"schema_source\":\"cf\",\"schema_definition\":\"1\"}}}}\n",
                    st.catalog_id_hex, st.binding_hex, st.next_serial
                ));
                for row in &st.snapshot_rows {
                    out.push_str(row);
                    out.push('\n');
                }
                out.push_str(&format!(
                    "{{\"type\":\"footer\",\"snapshot_seq\":{}}}\n",
                    st.snapshot_seq
                ));
                ("200 OK", "application/x-ndjson", out.into_bytes())
            }
        }
        ("POST", "/v1/lease/heartbeat") => (
            "200 OK",
            "application/json",
            br#"{"active":true,"expires_ms":9999999999,"head_seq":0,"incarnation":1}"#.to_vec(),
        ),
        ("POST", "/v1/history/op") => {
            let op = json_str_field(body_str, "op").unwrap_or_default();
            if op == "initialize_layerstack" {
                let stack = json_str_field(body_str, "stack").unwrap();
                let name = json_str_field(body_str, "name").unwrap();
                let scope = json_str_field(body_str, "scope").unwrap();
                let profile = json_str_field(body_str, "profile").unwrap();
                let root = json_str_field(body_str, "genesis_root").unwrap();
                let stack_id = LayerStackId::from_slice(&hex_dec(&stack)).unwrap();
                let root_oid = ObjectId::from_bytes(&hex_dec(&root)).unwrap();
                let layer_hex = hex_enc(LayerId::derive(stack_id, None, root_oid).as_slice());
                let serial = st.next_serial;
                st.next_serial += 1;
                st.stack_id_hex = stack.clone();
                st.stack_name = name.clone();
                st.genesis_layer_hex = layer_hex.clone();
                st.genesis_root_hex = root.clone();
                st.head_seq += 1;
                let seq = st.head_seq;
                let payload = format!(
                    r#"{{"layer_stack":{{"id":"{stack}","name":"{name}","scope":"{scope}","profile":"{profile}","head_layer":"{layer_hex}"}},"genesis_layer":{{"layer_id":"{layer_hex}","root_id":"{root}","logical":100,"history_serial":{serial}}}}}"#
                );
                st.changes
                    .push((seq, "initialize_layerstack".to_owned(), payload.clone()));
                (
                    "200 OK",
                    "application/json",
                    format!(
                        r#"{{"ok":true,"head_seq":{seq},"incarnation":1,"result":{{}},"change_entries":[{{"seq":{seq},"kind":"initialize_layerstack","payload":{payload},"created_ms":100}}]}}"#
                    )
                    .into_bytes(),
                )
            } else if op == "fork" {
                let stack = json_str_field(body_str, "stack").unwrap();
                let branch = json_str_field(body_str, "branch").unwrap();
                let name = json_str_field(body_str, "name").unwrap();
                let base_layer = st.genesis_layer_hex.clone();
                st.head_seq += 1;
                let seq = st.head_seq;
                let payload = format!(
                    r#"{{"snapshot":{{"branch":{{"id":"{branch}","stack":"{stack}","name":"{name}","base_layer":"{base_layer}","forked_from":null,"head_commit":null}}}}}}"#
                );
                st.changes.push((seq, "fork".to_owned(), payload.clone()));
                (
                    "200 OK",
                    "application/json",
                    format!(
                        r#"{{"ok":true,"head_seq":{seq},"incarnation":1,"result":{{}},"change_entries":[{{"seq":{seq},"kind":"fork","payload":{payload},"created_ms":100}}]}}"#
                    )
                    .into_bytes(),
                )
            } else {
                (
                    "400 Bad Request",
                    "application/json",
                    br#"{"error":{"code":"invalid_input","message":"unsupported op"}}"#.to_vec(),
                )
            }
        }
        ("POST", "/v1/reserve") => {
            let packs = json_u64_field(body_str, "packs").unwrap_or(0) as i64;
            let ords = json_u64_field(body_str, "ordinals").unwrap_or(0);
            let fp = st.next_pack_id;
            let fo = st.next_ordinal;
            st.next_pack_id += packs;
            st.next_ordinal += ords;
            st.head_seq += 1;
            let seq = st.head_seq;
            let payload = format!(
                r#"{{"next_pack_id":{},"next_ordinal":{}}}"#,
                st.next_pack_id, st.next_ordinal
            );
            st.changes
                .push((seq, "reserve".to_owned(), payload.clone()));
            (
                "200 OK",
                "application/json",
                format!(
                    r#"{{"first_pack_id":{fp},"first_ordinal":{fo},"head_seq":{seq},"incarnation":1,"change_entries":[{{"seq":{seq},"kind":"reserve","payload":{payload},"created_ms":100}}]}}"#
                )
                .into_bytes(),
            )
        }
        ("POST", "/v1/lane/hold") => {
            let tok = format!("lane-tok-{}", st.head_seq + 1);
            st.active_lane_token = Some(tok.clone());
            if body_str.contains("\"reserve\":") {
                let packs = json_u64_field(body_str, "packs").unwrap_or(0) as i64;
                let ords = json_u64_field(body_str, "ordinals").unwrap_or(0);
                let fp = st.next_pack_id;
                let fo = st.next_ordinal;
                st.next_pack_id += packs;
                st.next_ordinal += ords;
                st.head_seq += 1;
                let seq = st.head_seq;
                let payload = format!(
                    r#"{{"next_pack_id":{},"next_ordinal":{}}}"#,
                    st.next_pack_id, st.next_ordinal
                );
                st.changes
                    .push((seq, "reserve".to_owned(), payload.clone()));
                (
                    "200 OK",
                    "application/json",
                    format!(
                        r#"{{"owner_token":"{tok}","expires_ms":9999999999,"unmoved":true,"reserved":{{"first_pack_id":{fp},"packs":{packs},"first_ordinal":{fo},"ordinals":{ords}}},"head_seq":{seq},"incarnation":1,"change_entries":[{{"seq":{seq},"kind":"reserve","payload":{payload},"created_ms":100}}]}}"#
                    )
                    .into_bytes(),
                )
            } else {
                let seq = st.head_seq;
                (
                    "200 OK",
                    "application/json",
                    format!(
                        r#"{{"owner_token":"{tok}","expires_ms":9999999999,"unmoved":true,"head_seq":{seq},"incarnation":1,"change_entries":[]}}"#
                    )
                    .into_bytes(),
                )
            }
        }
        ("POST", "/v1/lane/pass") => {
            let tok = json_str_field(body_str, "owner_token").unwrap_or_default();
            let released = if st.active_lane_token.as_deref() == Some(tok.as_str()) {
                st.active_lane_token = None;
                true
            } else {
                false
            };
            let seq = st.head_seq;
            (
                "200 OK",
                "application/json",
                format!(
                    r#"{{"ok":true,"released":{released},"head_seq":{seq},"incarnation":1,"change_entries":[]}}"#
                )
                .into_bytes(),
            )
        }
        ("POST", "/v1/commit/fused") => {
            if st.force_next_fused_race {
                st.force_next_fused_race = false;
                let seq = st.head_seq;
                (
                    "409 Conflict",
                    "application/json",
                    format!(
                        r#"{{"outcome":"race","reason":"forced_race","head_seq":{seq},"incarnation":1,"change_entries":[]}}"#
                    )
                    .into_bytes(),
                )
            } else {
                let branch = json_str_field(body_str, "branch").unwrap();
                let base_hex = json_str_field(body_str, "expected_base").unwrap();
                let parent_hex = json_str_field(body_str, "expected_head");
                let root = json_str_field(body_str, "candidate_root").unwrap();
                let attempt = json_str_field(body_str, "attempt").unwrap();
                let lane_tok = json_str_field(body_str, "lane_token");
                let release_lane = body_str.contains("\"release_lane\":true");
                let branch_id = BranchId::from_slice(&hex_dec(&branch)).unwrap();
                let base_id = LayerId::from_slice(&hex_dec(&base_hex)).unwrap();
                let parent_id = parent_hex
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
                let parent_json = match &parent_hex {
                    Some(p) => format!("\"{p}\""),
                    None => "null".to_owned(),
                };
                let serial = st.next_serial;
                st.next_serial += 1;
                st.head_seq += 1;
                let seq = st.head_seq;
                let stack = st.stack_id_hex.clone();
                let lane_rel_field = if release_lane {
                    let released = match (&lane_tok, &st.active_lane_token) {
                        (Some(t), Some(act)) if t == act => {
                            st.active_lane_token = None;
                            true
                        }
                        _ => false,
                    };
                    format!(",\"lane_released\":{released}")
                } else {
                    String::new()
                };
                let payload = format!(
                    r#"{{"publication":null,"binding_hint_blocks":[],"commit":{{"commit_id":"{cid_hex}","layer_stack_id":"{stack}","root_id":"{root}","parent_commit_id":{parent_json},"base_layer_id":"{base_hex}","second_parent_id":null,"branch_id":"{branch}","via":1,"message":null,"merged_from_id":null,"created_ms":1000,"logical":0,"new_canonical":0,"new_stored":0,"new_metadata":0,"lww_b64":"","displaced_id":null,"attempt":"{attempt}","history_serial":{serial},"caller":null}},"commit_lineage":{{"commit_id":"{cid_hex}","run":"{cid_hex}","depth":1,"newest":{serial},"merged":null}},"branch_advance":{{"branch_id":"{branch}","head_commit_id":"{cid_hex}"}}}}"#
                );
                st.changes
                    .push((seq, "commit_fused".to_owned(), payload.clone()));
                (
                    "200 OK",
                    "application/json",
                    format!(
                        r#"{{"outcome":"committed","commit_id":"{cid_hex}","history_serial":{serial},"displaced_id":null,"created_ms":1000,"head_seq":{seq},"incarnation":1{lane_rel_field},"change_entries":[{{"seq":{seq},"kind":"commit_fused","payload":{payload},"created_ms":100}}]}}"#
                    )
                    .into_bytes(),
                )
            }
        }
        _ => (
            "404 Not Found",
            "application/json",
            br#"{"error":{"code":"not_found","message":"unknown"}}"#.to_vec(),
        ),
    };

    let mut hdr = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\n{extra_resp_hdr}Content-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        resp_body.len()
    )
    .into_bytes();
    hdr.extend_from_slice(&resp_body);
    Some(hdr)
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

fn selection(port: u16, cache_dir: &std::path::Path) -> CloudflareSelection {
    let mut sel = CloudflareSelection::new(
        format!("http://127.0.0.1:{port}"),
        "perf-store",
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

#[test]
fn do_round_trips_cold_warm_inline_sync_fork_and_commit() {
    let srv = MockDo::start();
    let dir_a = TempDir::new("a");
    let dir_b = TempDir::new("b");
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"perf-binding-key".to_vec(),
        cursor_key: [0x22; 32],
    };

    // 1. Cold create: reuses warm DoClient from /v1/init -> /v1/open -> /v1/lease/heartbeat (1 accept!), 0 /v1/sync!
    let handles = CloudflareHandles::create(
        &selection(srv.port, dir_a.path()),
        StoragePolicy::default(),
        &cfg,
    )
    .unwrap();
    {
        let st = srv.state.lock().unwrap();
        assert_eq!(
            st.accepts, 1,
            "create must reuse warm socket across init->open->lease"
        );
        assert_eq!(st.count("POST /v1/init"), 1);
        assert_eq!(st.count("POST /v1/open"), 1);
        assert_eq!(
            st.count("GET /v1/sync"),
            0,
            "head_seq==0 must skip /v1/sync"
        );
        assert_eq!(st.count("POST /v1/lease/heartbeat"), 1);
    }

    // 2. Cold read-only open on fresh cache_dir when head_seq == 0: 1 RTT total!
    srv.state.lock().unwrap().reset_counts();
    let ro_cold = CloudflareHandles::open_read_only(
        &selection(srv.port, dir_b.path()),
        &cfg.binding_key,
        cfg.cursor_key,
    )
    .unwrap();
    {
        let st = srv.state.lock().unwrap();
        assert_eq!(st.count("POST /v1/open"), 1);
        assert_eq!(
            st.count("GET /v1/sync"),
            0,
            "cold open at head_seq==0 must skip /v1/sync"
        );
        assert_eq!(
            st.count("POST /v1/lease/heartbeat"),
            0,
            "read-only open must not take lease"
        );
        assert_eq!(st.last_open_has_since_seq, None);
    }
    ro_cold.close();
    assert_eq!(
        srv.state.lock().unwrap().count("POST /v1/lease/heartbeat"),
        0
    );

    // 3. Initialize stack + fork + 1-RTT fused commit on writer (handles), while dir_b stays at seq=0.
    srv.state.lock().unwrap().reset_counts();
    let scope = ObjectId::for_bytes(b"scope");
    let profile = ObjectId::for_bytes(b"profile");
    let gen_root = ObjectId::for_bytes(b"root-0");
    let stack_id = LayerStackId::from_bytes([0x31; 17]).unwrap();
    let stack = handles
        .history
        .initialize_layerstack(&StackInitialization {
            stack: stack_id,
            name: HistoryName::new("proj").unwrap(),
            scope,
            profile,
            genesis_root: gen_root,
            logical: 100,
        })
        .unwrap();
    let br_name = HistoryName::new("dev").unwrap();
    let br_id = BranchId::named(stack_id, &br_name);
    let _snap = handles
        .history
        .fork(&ForkRequest {
            stack: stack_id,
            branch: br_id,
            name: br_name,
            source: ForkSource::Layer(stack.head_layer),
        })
        .unwrap();
    assert_eq!(srv.state.lock().unwrap().count("POST /v1/history/op"), 2);

    let committer = handles.history.committer();
    let req = CommitRequest {
        branch: br_id,
        expected_head: None,
        expected_base: stack.head_layer,
        expected_root: gen_root,
        candidate_root: ObjectId::for_bytes(b"root-1"),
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
            attempt: Some(CommitAttempt::from_slice(&[0xaa; 16]).unwrap()),
            caller: None,
        },
    };
    let _ = committer.commit(None, stack_id, &req, &[]).unwrap();
    assert_eq!(srv.state.lock().unwrap().count("POST /v1/commit/fused"), 1);

    // 4. Warm open on dir_b (at seq 0, DO head_seq 3): 1 RTT via /v1/open since_seq + inline sync!
    srv.state.lock().unwrap().reset_counts();
    let ro_warm = CloudflareHandles::open_read_only(
        &selection(srv.port, dir_b.path()),
        &cfg.binding_key,
        cfg.cursor_key,
    )
    .unwrap();
    {
        let st = srv.state.lock().unwrap();
        assert_eq!(st.last_open_has_since_seq, Some(0));
        assert_eq!(st.count("POST /v1/open"), 1);
        assert_eq!(
            st.count("GET /v1/sync"),
            0,
            "inline sync from /v1/open must eliminate /v1/sync RTT"
        );
    }
    assert!(ro_warm.history.branch(br_id).unwrap().is_some());
    ro_warm.close();

    // 5. Warm open on dir_b when already up-to-date (seq == head_seq == 3): 1 RTT, 0 /v1/sync!
    srv.state.lock().unwrap().reset_counts();
    let ro_current = CloudflareHandles::open_read_only(
        &selection(srv.port, dir_b.path()),
        &cfg.binding_key,
        cfg.cursor_key,
    )
    .unwrap();
    {
        let st = srv.state.lock().unwrap();
        assert_eq!(st.last_open_has_since_seq, Some(3));
        assert_eq!(st.count("POST /v1/open"), 1);
        assert_eq!(st.count("GET /v1/sync"), 0);
    }
    ro_current.close();

    // 6. Fork another branch, then test:
    //    (a) has_more:true pagination fallback
    //    (b) backwards-compatible fallback when DO omits `sync`
    //    (c) reset_required:true skips /v1/sync and fetches /v1/snapshot
    //    (d) One-Attempt Rule: dropped /v1/open fails immediately without retry
    let br2_name = HistoryName::new("dev2").unwrap();
    let br2_id = BranchId::named(stack_id, &br2_name);
    handles
        .history
        .fork(&ForkRequest {
            stack: stack_id,
            branch: br2_id,
            name: br2_name,
            source: ForkSource::Layer(stack.head_layer),
        })
        .unwrap();
    let br3_name = HistoryName::new("dev3").unwrap();
    let br3_id = BranchId::named(stack_id, &br3_name);
    handles
        .history
        .fork(&ForkRequest {
            stack: stack_id,
            branch: br3_id,
            name: br3_name,
            source: ForkSource::Layer(stack.head_layer),
        })
        .unwrap();

    // (a) has_more: true
    {
        let mut st = srv.state.lock().unwrap();
        st.reset_counts();
        st.force_inline_has_more = true;
    }
    let ro_more = CloudflareHandles::open_read_only(
        &selection(srv.port, dir_b.path()),
        &cfg.binding_key,
        cfg.cursor_key,
    )
    .unwrap();
    assert_eq!(srv.state.lock().unwrap().count("POST /v1/open"), 1);
    assert_eq!(srv.state.lock().unwrap().count("GET /v1/sync"), 1);
    assert!(ro_more.history.branch(br3_id).unwrap().is_some());
    ro_more.close();
    srv.state.lock().unwrap().force_inline_has_more = false;

    // (b) omit_inline_sync backwards-compat fallback
    let br4_name = HistoryName::new("dev4").unwrap();
    let br4_id = BranchId::named(stack_id, &br4_name);
    handles
        .history
        .fork(&ForkRequest {
            stack: stack_id,
            branch: br4_id,
            name: br4_name,
            source: ForkSource::Layer(stack.head_layer),
        })
        .unwrap();
    {
        let mut st = srv.state.lock().unwrap();
        st.reset_counts();
        st.omit_inline_sync = true;
    }
    let ro_fallback = CloudflareHandles::open_read_only(
        &selection(srv.port, dir_b.path()),
        &cfg.binding_key,
        cfg.cursor_key,
    )
    .unwrap();
    assert_eq!(srv.state.lock().unwrap().count("POST /v1/open"), 1);
    assert_eq!(srv.state.lock().unwrap().count("GET /v1/sync"), 1);
    assert!(ro_fallback.history.branch(br4_id).unwrap().is_some());
    ro_fallback.close();
    srv.state.lock().unwrap().omit_inline_sync = false;

    // (c) reset_required: true skips /v1/sync
    {
        let mut st = srv.state.lock().unwrap();
        st.reset_counts();
        st.force_inline_reset = true;
        st.head_seq += 1;
        st.snapshot_seq = st.head_seq;
    }
    let ro_reset = CloudflareHandles::open_read_only(
        &selection(srv.port, dir_b.path()),
        &cfg.binding_key,
        cfg.cursor_key,
    )
    .unwrap();
    {
        let st = srv.state.lock().unwrap();
        assert_eq!(st.count("POST /v1/open"), 1);
        assert_eq!(
            st.count("GET /v1/sync"),
            0,
            "inline reset_required must skip /v1/sync"
        );
        assert_eq!(st.count("GET /v1/snapshot"), 1);
    }
    ro_reset.close();
    srv.state.lock().unwrap().force_inline_reset = false;

    // (d) One-Attempt Rule on dropped /v1/open
    {
        let mut st = srv.state.lock().unwrap();
        st.reset_counts();
        st.drop_next_open = true;
    }
    let err = CloudflareHandles::open_read_only(
        &selection(srv.port, dir_b.path()),
        &cfg.binding_key,
        cfg.cursor_key,
    )
    .err()
    .expect("dropped /v1/open must fail");
    assert_eq!(err, PersistenceError::Uncertain);
    assert_eq!(srv.state.lock().unwrap().count("POST /v1/open"), 1);

    handles.close();
}

#[test]
fn catalog_sqlite_query_plans_have_no_unexpected_scans_or_temp_sorts() {
    let srv = MockDo::start();
    let dir = TempDir::new("plans");
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"plan-binding-key".to_vec(),
        cursor_key: [0x33; 32],
    };
    let handles = CloudflareHandles::create(
        &selection(srv.port, dir.path()),
        StoragePolicy::default(),
        &cfg,
    )
    .unwrap();
    let db_path = handles
        .acquisition
        .placement()
        .unwrap()
        .join("catalog.sqlite");
    handles.close();

    let conn =
        rusqlite::Connection::open_with_flags(&db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
    let queries = [
        ("allocation_cursor", "SELECT next_pack_id, next_ordinal FROM store_policy WHERE id = 1", 0usize),
        ("read_policy", "SELECT schema_version, format_profile, small_file_threshold_bytes, whole_file_delta_max_depth, chunk_delta_max_depth, metadata_delta_max_depth FROM store_policy WHERE id = 1", 0),
        ("locations_after_some", "SELECT object_id, role, canonical_length, group_number, record_number, pack_id FROM object_location WHERE object_id > ?1 ORDER BY object_id LIMIT ?2", 2),
        ("locate", "SELECT o.object_id, o.role, o.canonical_length, o.group_number, o.record_number, p.pack_id, p.domain, p.digest, p.length FROM object_location o JOIN pack p ON p.pack_id = o.pack_id WHERE o.object_id IN (?1, ?2)", 2),
        ("locate_chains", "SELECT o.object_id, o.role, o.canonical_length, o.group_number, o.record_number, o.pack_id, o.ancestors, p.domain, p.digest, p.length, p.directory FROM object_location o LEFT JOIN pack p ON p.pack_id = o.pack_id WHERE o.object_id IN (?1, ?2)", 2),
        ("read_pack_rows", "SELECT pack_id, domain, digest, length, directory FROM pack WHERE pack_id IN (?1, ?2) ORDER BY pack_id", 2),
        ("inode_values", "SELECT first_ordinal, last_ordinal, body FROM inode_value_block WHERE last_ordinal >= ?1 AND first_ordinal <= ?2 ORDER BY first_ordinal", 2),
        ("commit_roots_by_ids", r#"SELECT commit_id, root_id FROM "commit" WHERE commit_id IN (?1, ?2)"#, 2),
        ("layer_roots_by_ids", "SELECT layer_id, root_id FROM layer WHERE layer_id IN (?1, ?2)", 2),
        ("hint_blocks_of_groups", "SELECT grp, body FROM binding_hint_block WHERE grp IN (?1, ?2) ORDER BY grp, seq", 2),
        ("branch_by_id", "SELECT branch_id, layer_stack_id, name, base_layer_id, head_commit_id, forked_from_id FROM branch WHERE branch_id = ?1 AND NOT EXISTS (SELECT 1 FROM branch_retired r WHERE r.branch_id = branch.branch_id) AND NOT EXISTS (SELECT 1 FROM layer_stack_retired s WHERE s.layer_stack_id = branch.layer_stack_id)", 1),
        ("branch_by_name", "SELECT branch_id, layer_stack_id, name, base_layer_id, head_commit_id, forked_from_id FROM branch WHERE layer_stack_id = ?1 AND name = ?2 AND NOT EXISTS (SELECT 1 FROM branch_retired r WHERE r.branch_id = branch.branch_id) AND NOT EXISTS (SELECT 1 FROM layer_stack_retired s WHERE s.layer_stack_id = branch.layer_stack_id)", 2),
        ("commit_by_id", r#"SELECT commit_id, layer_stack_id, root_id, parent_commit_id, base_layer_id, second_parent_id, branch_id, via, message, merged_from_id, created_ms, logical, new_canonical, new_stored, new_metadata, lww, displaced_id, attempt, caller FROM "commit" WHERE commit_id = ?1"#, 1),
        ("commit_by_attempt", r#"SELECT commit_id, layer_stack_id, root_id, parent_commit_id, base_layer_id, second_parent_id, branch_id, via, message, merged_from_id, created_ms, logical, new_canonical, new_stored, new_metadata, lww, displaced_id, attempt, caller FROM "commit" WHERE attempt = ?1"#, 1),
        ("cf_sync_state", "SELECT applied_seq, catalog_id, catalog_incarnation, r2_prefix FROM cf_sync_state WHERE id = 1", 0),
    ];

    for (name, sql, nparams) in queries {
        let mut stmt = conn.prepare(&format!("EXPLAIN QUERY PLAN {sql}")).unwrap();
        let params_vec = vec![rusqlite::types::Value::Integer(1); nparams];
        let refs: Vec<&dyn rusqlite::ToSql> = params_vec
            .iter()
            .map(|v| v as &dyn rusqlite::ToSql)
            .collect();
        let details: Vec<String> = stmt
            .query_map(refs.as_slice(), |r| r.get::<_, String>(3))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for d in &details {
            assert!(
                (!d.contains("SCAN ") || d.contains("CONSTANT ROW"))
                    && !d.contains("TEMP B-TREE")
                    && !d.contains("AUTOMATIC"),
                "bad query plan for {name}: {d} (all: {details:?})"
            );
        }
    }
}

#[test]
fn snapshot_rehydration_scales_linearly_at_100_vs_1000_objects() {
    let mut times_ms = Vec::new();
    for count in [100usize, 1000usize] {
        let srv = MockDo::start();
        let dir = TempDir::new(&format!("scale-{count}"));
        let cfg = HistoryCatalogConfig {
            incarnation: 1,
            binding_key: b"scale-binding-key".to_vec(),
            cursor_key: [0x44; 32],
        };
        let init_h = CloudflareHandles::create(
            &selection(srv.port, dir.path()),
            StoragePolicy::default(),
            &cfg,
        )
        .unwrap();
        init_h.close();

        let dir_b64 = b64_roundtrip(&[0x5a; 48])
            .map(|_| "Wlp".to_owned())
            .unwrap_or_else(|| "AAAA".to_owned());
        let _ = dir_b64;
        let pack_dir_b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        {
            let mut st = srv.state.lock().unwrap();
            st.head_seq = 1;
            st.snapshot_seq = 1;
            st.snapshot_rows.push(format!(
                r#"{{"type":"row","table":"pack","row":{{"pack_id":1,"domain":1,"digest":"{}","length":1024,"directory_b64":"{pack_dir_b64}"}}}}"#,
                "ab".repeat(32)
            ));
            for i in 0..count {
                let mut id = [0u8; 32];
                id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                st.snapshot_rows.push(format!(
                    r#"{{"type":"row","table":"object_location","row":{{"object_id":"{}","role":1,"canonical_length":128,"pack_id":1,"group_number":0,"record_number":{},"ancestors_b64":null}}}}"#,
                    hex_enc(&id),
                    i % 8000
                ));
            }
        }

        let cold_dir = TempDir::new(&format!("cold-{count}"));
        let t0 = Instant::now();
        let ro = CloudflareHandles::open_read_only(
            &selection(srv.port, cold_dir.path()),
            &cfg.binding_key,
            cfg.cursor_key,
        )
        .unwrap();
        let mut all_ids = Vec::with_capacity(count);
        for i in 0..count {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            all_ids.push(ObjectId::from_bytes(&id).unwrap());
        }
        let mut located = Vec::new();
        ro.storage.locate(&all_ids, &mut located).unwrap();
        assert_eq!(located.len(), count);
        let elapsed = t0.elapsed().as_secs_f64() * 1000.0;
        ro.close();
        times_ms.push(elapsed);
    }
    let ratio = times_ms[1] / times_ms[0].max(0.1);
    eprintln!(
        "snapshot rehydrate+locate 100={:.2}ms 1000={:.2}ms ratio={:.2}x",
        times_ms[0], times_ms[1], ratio
    );
    assert!(
        ratio < 25.0,
        "expected linear scaling (~10x), got {ratio:.2}x (100={:.2}ms, 1000={:.2}ms)",
        times_ms[0],
        times_ms[1]
    );
}

#[test]
fn codec_differential_json_and_base64_and_escape_edge_cases() {
    for len in 0..=300usize {
        let bytes: Vec<u8> = (0..len).map(|i| ((i * 73) ^ 0x5a) as u8).collect();
        let decoded = b64_roundtrip(&bytes).expect("b64 roundtrip");
        assert_eq!(decoded, bytes, "b64 mismatch at len={len}");
    }
    let sample = r#"{"a":"plain ascii","b":"line1\nline2\t\"q\"\\bs\b\f\r\u0001","c":"utf8-αβγ-🦀","d":[0,-1,9223372036854775807,true,false,null],"e":{}}"#;
    let out = json_roundtrip(sample).unwrap();
    let out2 = json_roundtrip(&out).unwrap();
    assert_eq!(out, out2);
}

fn gzip_compress_cli(raw: &[u8]) -> Vec<u8> {
    use std::process::{Command, Stdio};
    let mut child = Command::new("gzip")
        .arg("-c")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn gzip");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(raw)
        .expect("write gzip stdin");
    let out = child.wait_with_output().expect("wait gzip");
    assert!(out.status.success(), "gzip failed");
    out.stdout
}

#[test]
fn global_do_kept_pool_reuses_sockets_across_handle_opens_and_isolates_ports() {
    let srv1 = MockDo::start();
    let srv2 = MockDo::start();
    let dir1 = TempDir::new("pool-1");
    let dir2 = TempDir::new("pool-2");
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"pool-binding-key".to_vec(),
        cursor_key: [0x51; 32],
    };

    let created = CloudflareHandles::create(
        &selection(srv1.port, dir1.path()),
        StoragePolicy::default(),
        &cfg,
    )
    .unwrap();
    created.close();
    drop(created);
    assert_eq!(
        srv1.state.lock().unwrap().accepts,
        1,
        "initial create must open 1 socket and donate it on drop"
    );

    // 5 sequential open_read_only + drop cycles must reuse the warm pooled socket (0 new connects!).
    for iter in 0..5 {
        let ro = CloudflareHandles::open_read_only(
            &selection(srv1.port, dir1.path()),
            &cfg.binding_key,
            cfg.cursor_key,
        )
        .unwrap();
        let diag = ro.diagnostics().unwrap();
        assert_eq!(
            diag.connect_ns, 0,
            "iteration {iter} must reuse warm GLOBAL_DO_KEPT socket with 0 connect_ns"
        );
        ro.close();
        drop(ro);
    }
    assert_eq!(
        srv1.state.lock().unwrap().accepts,
        1,
        "all 5 handle reopens must reuse the single warm socket"
    );

    // Opening against a distinct port must never cross-contaminate srv1's pooled socket.
    let created2 = CloudflareHandles::create(
        &selection(srv2.port, dir2.path()),
        StoragePolicy::default(),
        &cfg,
    )
    .unwrap();
    created2.close();
    drop(created2);
    assert_eq!(srv2.state.lock().unwrap().accepts, 1);
    assert_eq!(srv1.state.lock().unwrap().accepts, 1);
}

#[test]
fn storage_policy_cached_across_locate_chains_without_extra_sqlite_reads() {
    let srv = MockDo::start();
    let dir = TempDir::new("policy-cache");
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"policy-cache-binding".to_vec(),
        cursor_key: [0x61; 32],
    };
    let handles = CloudflareHandles::create(
        &selection(srv.port, dir.path()),
        StoragePolicy::default(),
        &cfg,
    )
    .unwrap();

    let s0 = handles.diagnostics().unwrap().read_snapshots;
    let p1 = handles.storage.policy().unwrap();
    let s1 = handles.diagnostics().unwrap().read_snapshots;
    assert_eq!(s1 - s0, 1, "first policy() reads SQLite once");

    for _ in 0..10 {
        let p = handles.storage.policy().unwrap();
        assert_eq!(p, p1);
    }
    let s2 = handles.diagnostics().unwrap().read_snapshots;
    assert_eq!(
        s2, s1,
        "cached policy() must perform 0 SQLite read transactions"
    );

    let missing_oid = ObjectId::for_bytes(b"unindexed-object");
    let mut rows = Vec::new();
    let mut chains = LocatedChains::default();
    for _ in 0..16 {
        handles
            .storage
            .locate_chains(&[missing_oid], &mut rows, &mut chains)
            .unwrap();
    }
    let s3 = handles.diagnostics().unwrap().read_snapshots;
    assert_eq!(
        s3 - s2,
        16,
        "16 locate_chains calls must open exactly 16 SQLite read snapshots (1 each, not 2)"
    );
    handles.close();
}

#[test]
fn held_lane_commit_loop_eliminates_reserve_and_pass_round_trips() {
    let srv = MockDo::start();
    let dir = TempDir::new("lane-rtt");
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"lane-rtt-binding".to_vec(),
        cursor_key: [0x71; 32],
    };
    let handles = CloudflareHandles::create(
        &selection(srv.port, dir.path()),
        StoragePolicy::default(),
        &cfg,
    )
    .unwrap();

    let scope = ObjectId::for_bytes(b"lane-scope");
    let profile = ObjectId::for_bytes(b"lane-profile");
    let gen_root = ObjectId::for_bytes(b"lane-root-0");
    let stack_id = LayerStackId::from_bytes([0x31; 17]).unwrap();
    let stack = handles
        .history
        .initialize_layerstack(&StackInitialization {
            stack: stack_id,
            name: HistoryName::new("laneproj").unwrap(),
            scope,
            profile,
            genesis_root: gen_root,
            logical: 100,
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

    srv.state.lock().unwrap().reset_counts();
    let committer = handles.history.committer();
    let mut prev_head = None;
    let mut prev_root = gen_root;

    for step in 1..=5u8 {
        let rt_before = handles.diagnostics().unwrap().round_trips;
        let (lane, unmoved) = handles
            .history
            .publish_lane_unmoved(br_id, prev_head, stack.head_layer)
            .unwrap();
        assert!(unmoved);

        let resv = handles
            .storage
            .reserve(Reserve {
                packs: 1,
                ordinals: 8,
            })
            .unwrap();
        assert_eq!(resv.first_pack_id, i64::from(step));
        assert_eq!(resv.first_ordinal, 1 + u32::from(step - 1) * 8);

        let next_root = ObjectId::for_bytes(&[b'r', step]);
        let req = CommitRequest {
            branch: br_id,
            expected_head: prev_head,
            expected_base: stack.head_layer,
            expected_root: prev_root,
            candidate_root: next_root,
            profile,
            scope,
            second_parent: None,
            required_head: Some(
                prev_head
                    .map(NodeId::Commit)
                    .unwrap_or(NodeId::Layer(stack.head_layer)),
            ),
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
                attempt: Some(CommitAttempt::from_slice(&[step + 0x20; 16]).unwrap()),
                caller: None,
            },
        };
        let out = committer.commit(None, stack_id, &req, &[]).unwrap();
        let cid = match out {
            layerfs_history::records::CommitOutcome::Committed { record, .. } => record.id,
            other => panic!("expected Committed, got {other:?}"),
        };
        drop(lane);

        let rt_after = handles.diagnostics().unwrap().round_trips;
        assert_eq!(
            rt_after - rt_before,
            2,
            "commit {step} must take 2 DO RTTs (lane/hold + commit/fused), got {}",
            rt_after - rt_before
        );
        prev_head = Some(cid);
        prev_root = next_root;
    }

    {
        let st = srv.state.lock().unwrap();
        assert_eq!(st.count("POST /v1/lane/hold"), 5);
        assert_eq!(
            st.count("POST /v1/reserve"),
            0,
            "pre-reserved IDs in /v1/lane/hold must eliminate /v1/reserve RTT"
        );
        assert_eq!(st.count("POST /v1/commit/fused"), 5);
        assert_eq!(
            st.count("POST /v1/lane/pass"),
            0,
            "release_lane in /v1/commit/fused must eliminate /v1/lane/pass RTT"
        );
        assert!(st.active_lane_token.is_none());
    }

    // On 409 Fused::Race, /v1/commit/fused must NOT release the lane, and Drop(lane) MUST call /v1/lane/pass!
    srv.state.lock().unwrap().force_next_fused_race = true;
    let (lane_race, _) = handles
        .history
        .publish_lane_unmoved(br_id, prev_head, stack.head_layer)
        .unwrap();
    let race_req = CommitRequest {
        branch: br_id,
        expected_head: prev_head,
        expected_base: stack.head_layer,
        expected_root: prev_root,
        candidate_root: ObjectId::for_bytes(b"race-root"),
        profile,
        scope,
        second_parent: None,
        required_head: Some(NodeId::Commit(prev_head.unwrap())),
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
            attempt: Some(CommitAttempt::from_slice(&[0x99; 16]).unwrap()),
            caller: None,
        },
    };
    assert!(matches!(
        committer.commit(None, stack_id, &race_req, &[]),
        Err(Fused::Race)
    ));
    assert!(
        srv.state.lock().unwrap().active_lane_token.is_some(),
        "lane must stay held after 409 race so fallback can run under the same hold"
    );
    drop(lane_race);
    assert_eq!(
        srv.state.lock().unwrap().count("POST /v1/lane/pass"),
        1,
        "dropping unreleased lane after race must send /v1/lane/pass"
    );
    assert!(srv.state.lock().unwrap().active_lane_token.is_none());

    handles.close();
}

#[test]
fn gzip_snapshot_streaming_rehydrates_verifies_crc32_and_reuses_socket() {
    let srv = MockDo::start();
    let init_dir = TempDir::new("gz-init");
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"gzip-snap-binding".to_vec(),
        cursor_key: [0x81; 32],
    };
    let init_h = CloudflareHandles::create(
        &selection(srv.port, init_dir.path()),
        StoragePolicy::default(),
        &cfg,
    )
    .unwrap();
    init_h.close();
    drop(init_h);

    let count = 250usize;
    let pack_dir_b64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let mut ndjson = String::new();
    {
        let mut st = srv.state.lock().unwrap();
        st.head_seq = 5;
        st.snapshot_seq = 5;
        ndjson.push_str(r#"{"type":"header","snapshot_seq":5,"schema_version":1}"#);
        ndjson.push('\n');
        ndjson.push_str(&format!(
            r#"{{"type":"row","table":"store_policy","row":{{"schema_version":1,"format_profile":1,"small_file_threshold_bytes":131072,"whole_file_delta_max_depth":16,"chunk_delta_max_depth":16,"metadata_delta_max_depth":8,"next_pack_id":2,"next_ordinal":1,"trace_salt":"{}"}}}}"#,
            st.trace_salt_hex
        ));
        ndjson.push('\n');
        ndjson.push_str(&format!(
            r#"{{"type":"row","table":"history_meta","row":{{"catalog_id":"{}","catalog_incarnation":1,"binding_key":"{}","identity_format":3,"schema_version":1,"next_history_serial":1,"schema_source":"cf","schema_definition":"1"}}}}"#,
            st.catalog_id_hex, st.binding_hex
        ));
        ndjson.push('\n');
        ndjson.push_str(&format!(
            r#"{{"type":"row","table":"pack","row":{{"pack_id":1,"domain":1,"digest":"{}","length":2048,"directory_b64":"{pack_dir_b64}"}}}}"#,
            "cd".repeat(32)
        ));
        ndjson.push('\n');
        for i in 0..count {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(i as u64).to_be_bytes());
            ndjson.push_str(&format!(
                r#"{{"type":"row","table":"object_location","row":{{"object_id":"{}","role":1,"canonical_length":256,"pack_id":1,"group_number":0,"record_number":{},"ancestors_b64":null}}}}"#,
                hex_enc(&id),
                i
            ));
            ndjson.push('\n');
        }
        ndjson.push_str(r#"{"type":"footer","snapshot_seq":5}"#);
        ndjson.push('\n');

        let gz = gzip_compress_cli(ndjson.as_bytes());
        assert!(
            gz.len() * 5 < ndjson.len(),
            "expected >5x gzip compression, raw={} gz={}",
            ndjson.len(),
            gz.len()
        );
        st.serve_gzip_snapshot = Some(gz);
        st.reset_counts();
    }

    // 1. Cold open streams Content-Encoding: gzip snapshot over the warm pooled socket (0 new accepts!)
    let cold_ok = TempDir::new("gz-cold-ok");
    let ro = CloudflareHandles::open_read_only(
        &selection(srv.port, cold_ok.path()),
        &cfg.binding_key,
        cfg.cursor_key,
    )
    .unwrap();
    {
        let st = srv.state.lock().unwrap();
        assert!(
            st.last_snapshot_accept_gzip,
            "DoClient must advertise Accept-Encoding: gzip"
        );
        assert_eq!(st.count("GET /v1/snapshot"), 1);
        assert_eq!(
            st.accepts, 0,
            "open + gzip snapshot stream must reuse warm socket from GLOBAL_DO_KEPT"
        );
    }
    let mut ids = Vec::with_capacity(count);
    for i in 0..count {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&(i as u64).to_be_bytes());
        ids.push(ObjectId::from_bytes(&id).unwrap());
    }
    let mut located = Vec::new();
    ro.storage.locate(&ids, &mut located).unwrap();
    assert_eq!(located.len(), count);
    // Keep-alive socket must still be usable after GzipReader finishes!
    assert_eq!(ro.storage.sync_catalog().unwrap(), 5);
    assert_eq!(srv.state.lock().unwrap().accepts, 0);
    ro.close();
    drop(ro);

    // 2. Corrupting the gzip CRC32 trailer must fail closed!
    {
        let mut st = srv.state.lock().unwrap();
        let mut bad_gz = st.serve_gzip_snapshot.clone().unwrap();
        let crc_idx = bad_gz.len() - 8;
        bad_gz[crc_idx] ^= 0xff;
        st.serve_gzip_snapshot = Some(bad_gz);
    }
    let cold_bad = TempDir::new("gz-cold-bad");
    let err = CloudflareHandles::open_read_only(
        &selection(srv.port, cold_bad.path()),
        &cfg.binding_key,
        cfg.cursor_key,
    )
    .err()
    .expect("corrupted gzip CRC32 must fail snapshot rehydration");
    assert_eq!(err, PersistenceError::Uncertain);
}
