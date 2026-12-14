//! Regression and fault-safety tests for coordinated foreground/background pack reads
//! in [`layerfs_persistence::CloudflareStorage`].

use layerfs_history::HistoryCatalogConfig;
use layerfs_persistence::{
    CloudflareHandles, CloudflareR2Config, CloudflareReadPolicy, CloudflareSelection,
};
use layerfs_storage::location::{PackDomain, PackInfo};
use layerfs_storage::pack::{assemble, build_group, PackLane};
use layerfs_storage::port::{
    GroupRead, GroupReadAnswer, PackPersistence, PackRange, PackReadChoice, PackReadPlan,
    PersistenceError, Publication, PublishedPack, Reserve,
};
use layerfs_storage::StoragePolicy;
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(1);
        let root = std::env::temp_dir();
        let p = root.join(format!(
            "layerfs-coord-test-{}-{}-{label}",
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

#[derive(Clone)]
struct Gate {
    pair: Arc<(Mutex<bool>, Condvar)>,
}

impl Gate {
    fn new() -> Self {
        Self {
            pair: Arc::new((Mutex::new(false), Condvar::new())),
        }
    }

    fn release(&self) {
        let (lock, cvar) = &*self.pair;
        *lock.lock().unwrap() = true;
        cvar.notify_all();
    }

    fn wait(&self, timeout: Duration) {
        let (lock, cvar) = &*self.pair;
        let guard = lock.lock().unwrap();
        let _ = cvar.wait_timeout_while(guard, timeout, |open| !*open);
    }
}

#[derive(Default)]
struct TestServerState {
    initialized: bool,
    incarnation: i64,
    binding_hex: String,
    catalog_id_hex: String,
    r2_prefix: String,
    trace_salt_hex: String,
    next_pack_id: i64,
    next_ordinal: i64,
    head_seq: u64,
    changes: Vec<(u64, String, String)>,
    r2_objects: BTreeMap<String, Vec<u8>>,
    r2_gets: usize,
    r2_whole_gets: usize,
    r2_range_gets: usize,
    r2_gets_started: usize,
    corrupt_remaining: usize,
    truncate_remaining: usize,
    fail_503_remaining: usize,
    r2_delay: Duration,
    /// When set, the first GET matching this substring notifies `arrived` and waits on `gate`.
    block_get_once: Option<(String, Gate, Gate)>,
    /// When set, ALL GETs wait on `gate` before replying.
    hold_all_gets: Option<Gate>,
}

struct TestServers {
    worker_url: String,
    r2_endpoint: String,
    state: Arc<Mutex<TestServerState>>,
    stop: Arc<AtomicBool>,
    do_addr: SocketAddr,
    r2_addr: SocketAddr,
    threads: Vec<JoinHandle<()>>,
}

impl TestServers {
    fn start() -> Self {
        let state = Arc::new(Mutex::new(TestServerState {
            incarnation: 1,
            next_pack_id: 1,
            next_ordinal: 1,
            ..Default::default()
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let do_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let r2_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let do_addr = do_listener.local_addr().unwrap();
        let r2_addr = r2_listener.local_addr().unwrap();
        do_listener.set_nonblocking(true).unwrap();
        r2_listener.set_nonblocking(true).unwrap();

        let t1 = spawn_accept(do_listener, Arc::clone(&state), Arc::clone(&stop), true);
        let t2 = spawn_accept(r2_listener, Arc::clone(&state), Arc::clone(&stop), false);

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

impl Drop for TestServers {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.do_addr);
        let _ = TcpStream::connect(self.r2_addr);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

fn spawn_accept(
    listener: TcpListener,
    state: Arc<Mutex<TestServerState>>,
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
    state: Arc<Mutex<TestServerState>>,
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

        if !is_do && method == "GET" {
            let (delay, gate_pair, hold_all) = {
                let mut st = state.lock().unwrap();
                st.r2_gets_started += 1;
                let g = if let Some((pat, arrived, gate)) = st.block_get_once.take() {
                    if target.contains(&pat) {
                        Some((arrived, gate))
                    } else {
                        st.block_get_once = Some((pat, arrived, gate));
                        None
                    }
                } else {
                    None
                };
                (st.r2_delay, g, st.hold_all_gets.clone())
            };
            if let Some((arrived, gate)) = gate_pair {
                arrived.release();
                gate.wait(Duration::from_secs(5));
            }
            if let Some(gate) = hold_all {
                gate.wait(Duration::from_secs(5));
            }
            if !delay.is_zero() {
                std::thread::sleep(delay);
            }
        }

        let (status, ctype, extra_headers, resp_bytes) = if is_do {
            dispatch_do(target, &body, &state)
        } else {
            dispatch_r2(method, target, &headers, &body, &state)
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
    state: &Arc<Mutex<TestServerState>>,
) -> (u16, &'static str, Vec<(&'static str, String)>, Vec<u8>) {
    let path = target.split('?').next().unwrap_or(target);
    let mut st = state.lock().unwrap();
    match method {
        "PUT" => {
            st.r2_objects.insert(path.to_owned(), body.to_vec());
            (200, "application/octet-stream", Vec::new(), Vec::new())
        }
        "GET" => {
            st.r2_gets += 1;
            if st.fail_503_remaining > 0 {
                st.fail_503_remaining -= 1;
                return (
                    503,
                    "application/xml",
                    Vec::new(),
                    b"<Error><Code>SlowDown</Code></Error>".to_vec(),
                );
            }
            let Some(mut data) = st.r2_objects.get(path).cloned() else {
                return (
                    404,
                    "application/xml",
                    Vec::new(),
                    b"<Error><Code>NoSuchKey</Code></Error>".to_vec(),
                );
            };
            if st.corrupt_remaining > 0 {
                st.corrupt_remaining -= 1;
                if let Some(last) = data.last_mut() {
                    *last ^= 0xff;
                }
            } else if st.truncate_remaining > 0 {
                st.truncate_remaining -= 1;
                let half = (data.len() / 2).max(1);
                data.truncate(half);
                return (200, "application/octet-stream", Vec::new(), data);
            }
            if let Some(range) = headers.get("range") {
                if let Some(spec) = range.strip_prefix("bytes=") {
                    if let Some((s, e)) = spec.split_once('-') {
                        st.r2_range_gets += 1;
                        let start: usize = s.parse().unwrap_or(0);
                        let end: usize = e
                            .parse()
                            .unwrap_or(data.len().saturating_sub(1))
                            .min(data.len().saturating_sub(1));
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
            st.r2_whole_gets += 1;
            (200, "application/octet-stream", Vec::new(), data)
        }
        _ => (404, "text/plain", Vec::new(), Vec::new()),
    }
}

fn dispatch_do(
    target: &str,
    body: &[u8],
    state: &Arc<Mutex<TestServerState>>,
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

fn make_selection(srv: &TestServers, cache_dir: &Path, prefetch: usize) -> CloudflareSelection {
    let mut sel = CloudflareSelection::new(
        &srv.worker_url,
        "coord-store",
        "coord-token",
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
    sel.prefetch_max_packs = prefetch;
    sel.enable_read_metrics = true;
    sel.read_policy = CloudflareReadPolicy::Coordinated;
    sel
}

fn build_pack(
    pack_id: i64,
    domain: PackDomain,
    lane: PackLane,
    group_count: usize,
    payload_bytes: usize,
    seed: u8,
) -> (PublishedPack, Vec<PackRange>, Vec<u8>) {
    let mut groups = Vec::with_capacity(group_count);
    for g in 0..group_count {
        let mut record = Vec::with_capacity(payload_bytes);
        record.push(0);
        for i in 1..payload_bytes {
            record.push(seed.wrapping_add(g as u8).wrapping_add((i % 251) as u8));
        }
        groups.push(build_group(lane, &[record], None).unwrap());
    }
    let body = assemble(lane, &groups).unwrap();
    let header = layerfs_storage::pack::layout::parse_directory_header(&body, body.len()).unwrap();
    let views = layerfs_storage::pack::layout::directory_group_views(&body, header).unwrap();
    let ranges = views
        .into_iter()
        .map(|v| PackRange {
            offset: v.start,
            length: v.end - v.start,
        })
        .collect();
    let pack = PublishedPack::seal(pack_id, domain, Arc::new(body.clone()));
    (pack, ranges, body)
}

fn pack_disk_count(cache_dir: &Path) -> usize {
    let mut count = 0usize;
    let cf = cache_dir.join("cloudflare");
    if let Ok(stores) = std::fs::read_dir(cf) {
        for s in stores.flatten() {
            let pdir = s.path().join("packs");
            if let Ok(shards) = std::fs::read_dir(pdir) {
                for sh in shards.flatten() {
                    if let Ok(files) = std::fs::read_dir(sh.path()) {
                        for f in files.flatten() {
                            if f.path().extension().and_then(|e| e.to_str()) == Some("pack") {
                                count += 1;
                            }
                        }
                    }
                }
            }
        }
    }
    count
}

struct SelectWholePlan;
impl PackReadPlan for SelectWholePlan {
    fn select(
        &mut self,
        _info: PackInfo,
        _prefix: &[u8],
    ) -> Result<PackReadChoice, PersistenceError> {
        Ok(PackReadChoice::Whole)
    }
}

fn wait_for_coalesced_waits(storage: &layerfs_persistence::CloudflareStorage, expected: u64) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while storage.read_metrics().fg_coalesced_waits < expected {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {expected} coalesced waiters; got {}",
            storage.read_metrics().fg_coalesced_waits
        );
        std::thread::yield_now();
    }
}

#[test]
fn concurrent_foreground_reads_same_pack_coalesce_to_single_r2_get() {
    let srv = TestServers::start();
    let dir_a = TempDir::new("coal-fg-a");
    let sel_a = make_selection(&srv, dir_a.path(), 0);
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"coord-fg-coal".to_vec(),
        cursor_key: [0x11; 32],
    };
    let handles_a = CloudflareHandles::create(&sel_a, StoragePolicy::default(), &cfg).unwrap();
    let resv = handles_a
        .storage
        .reserve(Reserve {
            packs: 1,
            ordinals: 0,
        })
        .unwrap();
    let (pack, ranges, body) = build_pack(
        resv.first_pack_id,
        PackDomain::Payload,
        PackLane::WholeFile,
        6,
        16 * 1024,
        0x21,
    );
    let info = pack.info();
    handles_a
        .storage
        .publish(&Publication {
            packs: vec![pack],
            ..Publication::default()
        })
        .unwrap();
    handles_a.close();

    // Hold the first R2 GET until all 8 reader threads are waiting/coalescing.
    let arrived = Gate::new();
    let release = Gate::new();
    let digest_hex = hex_enc(info.key.as_bytes());
    {
        let mut st = srv.state.lock().unwrap();
        st.r2_gets = 0;
        st.block_get_once = Some((digest_hex, arrived.clone(), release.clone()));
    }

    let dir_b = TempDir::new("coal-fg-b");
    let sel_b = make_selection(&srv, dir_b.path(), 0);
    let handles_b =
        CloudflareHandles::open_read_only(&sel_b, &cfg.binding_key, cfg.cursor_key).unwrap();

    let storage = Arc::clone(&handles_b.storage);
    let leader_ready = Gate::new();
    std::thread::scope(|s| {
        let mut workers = Vec::new();
        for tid in 0..8usize {
            let st = Arc::clone(&storage);
            let r = ranges[tid % ranges.len()];
            let exp_body = &body;
            let arrived_c = arrived.clone();
            let release_c = release.clone();
            let ready_c = leader_ready.clone();
            workers.push(s.spawn(move || {
                if tid == 0 {
                    // Thread 0 starts the leader GET; once it hits the server, release threads 1..7.
                    let st_waiter = Arc::clone(&st);
                    let leader_handle = std::thread::spawn(move || {
                        let mut out = Vec::new();
                        st_waiter.read_packs(&[info.pack_id], &mut out).unwrap();
                        out
                    });
                    arrived_c.wait(Duration::from_secs(3));
                    ready_c.release();
                    wait_for_coalesced_waits(&st, 7);
                    release_c.release();
                    let out = leader_handle.join().unwrap();
                    assert_eq!(out[0].body(), exp_body.as_slice());
                    return;
                }
                ready_c.wait(Duration::from_secs(3));
                if tid % 2 == 0 {
                    let mut out = Vec::new();
                    st.read_packs(&[info.pack_id], &mut out).unwrap();
                    assert_eq!(out[0].body(), exp_body.as_slice());
                } else {
                    let mut gout = Vec::new();
                    st.read_groups(
                        &[GroupRead {
                            pack: info,
                            ranges: vec![r],
                        }],
                        &mut gout,
                    )
                    .unwrap();
                    match &gout[0] {
                        GroupReadAnswer::Ranges(slices) => {
                            assert_eq!(
                                slices[0].as_slice(),
                                &exp_body[r.offset..r.offset + r.length]
                            );
                        }
                        other => panic!("expected Ranges, got {other:?}"),
                    }
                }
            }));
        }
        for w in workers {
            w.join().unwrap();
        }
    });

    let gets = srv.state.lock().unwrap().r2_gets;
    let metrics = handles_b.storage.read_metrics();
    assert_eq!(
        gets, 1,
        "8 concurrent readers on same pack must coalesce to 1 R2 GET"
    );
    assert!(
        metrics.fg_coalesced_hits >= 1,
        "expected coalesced hits, got {metrics:?}"
    );
    handles_b.close();
}

#[test]
fn foreground_coalesces_with_in_flight_background_prefetch() {
    let srv = TestServers::start();
    let dir_a = TempDir::new("coal-bg-a");
    let sel_a = make_selection(&srv, dir_a.path(), 0);
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"coord-bg-coal".to_vec(),
        cursor_key: [0x22; 32],
    };
    let handles_a = CloudflareHandles::create(&sel_a, StoragePolicy::default(), &cfg).unwrap();
    let resv = handles_a
        .storage
        .reserve(Reserve {
            packs: 1,
            ordinals: 0,
        })
        .unwrap();
    let (pack, ranges, body) = build_pack(
        resv.first_pack_id,
        PackDomain::Metadata,
        PackLane::Ordinary,
        4,
        4096,
        0x33,
    );
    let info = pack.info();
    handles_a
        .storage
        .publish(&Publication {
            packs: vec![pack],
            ..Publication::default()
        })
        .unwrap();
    handles_a.close();

    // Hold the background prefetch GET in flight until foreground starts reading.
    let arrived = Gate::new();
    let release = Gate::new();
    let digest_hex = hex_enc(info.key.as_bytes());
    {
        let mut st = srv.state.lock().unwrap();
        st.r2_gets = 0;
        st.block_get_once = Some((digest_hex, arrived.clone(), release.clone()));
    }

    let dir_b = TempDir::new("coal-bg-b");
    let sel_b = make_selection(&srv, dir_b.path(), 16);
    let handles_b =
        CloudflareHandles::open_read_only(&sel_b, &cfg.binding_key, cfg.cursor_key).unwrap();

    // Wait until background prefetch actually enters the R2 GET.
    arrived.wait(Duration::from_secs(3));

    let st_clone = Arc::clone(&handles_b.storage);
    let r = ranges[1];
    let fg_thread = std::thread::spawn(move || {
        let mut gout = Vec::new();
        st_clone
            .read_groups(
                &[GroupRead {
                    pack: info,
                    ranges: vec![r],
                }],
                &mut gout,
            )
            .unwrap();
        gout
    });

    // Wait deterministically for foreground to attach to background's in-flight slot, then release.
    wait_for_coalesced_waits(&handles_b.storage, 1);
    release.release();

    let gout = fg_thread.join().unwrap();
    match &gout[0] {
        GroupReadAnswer::Ranges(slices) => {
            assert_eq!(slices[0].as_slice(), &body[r.offset..r.offset + r.length]);
        }
        other => panic!("expected Ranges, got {other:?}"),
    }
    let gets = srv.state.lock().unwrap().r2_gets;
    let metrics = handles_b.storage.read_metrics();
    assert_eq!(
        gets, 1,
        "foreground must coalesce with active background prefetch"
    );
    assert_eq!(metrics.fg_coalesced_hits, 1);
    assert_eq!(metrics.prefetched_packs_used, 1);
    handles_b.close();
}

#[test]
fn adaptive_range_to_whole_preserves_sparse_reads_and_promotes_on_reuse() {
    let srv = TestServers::start();
    let dir_a = TempDir::new("adapt-a");
    let sel_a = make_selection(&srv, dir_a.path(), 0);
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"coord-adapt".to_vec(),
        cursor_key: [0x33; 32],
    };
    let handles_a = CloudflareHandles::create(&sel_a, StoragePolicy::default(), &cfg).unwrap();
    let resv = handles_a
        .storage
        .reserve(Reserve {
            packs: 2,
            ordinals: 0,
        })
        .unwrap();
    // Pack 1: 6 groups (~120 KiB total), Pack 2: 6 groups (~120 KiB total).
    let (p1, r1, b1) = build_pack(
        resv.first_pack_id,
        PackDomain::Payload,
        PackLane::WholeFile,
        6,
        20 * 1024,
        0x41,
    );
    let (p2, r2, b2) = build_pack(
        resv.first_pack_id + 1,
        PackDomain::Payload,
        PackLane::WholeFile,
        6,
        20 * 1024,
        0x52,
    );
    let i1 = p1.info();
    let i2 = p2.info();
    handles_a
        .storage
        .publish(&Publication {
            packs: vec![p1, p2],
            ..Publication::default()
        })
        .unwrap();
    handles_a.close();

    srv.state.lock().unwrap().r2_gets = 0;
    srv.state.lock().unwrap().r2_whole_gets = 0;
    srv.state.lock().unwrap().r2_range_gets = 0;

    let dir_b = TempDir::new("adapt-b");
    let sel_b = make_selection(&srv, dir_b.path(), 0);
    let handles_b =
        CloudflareHandles::open_read_only(&sel_b, &cfg.binding_key, cfg.cursor_key).unwrap();

    // 1. Sparse read on Pack 2 (1 group = ~16%): MUST stay a single Range GET, NOT cached whole.
    let mut out = Vec::new();
    handles_b
        .storage
        .read_groups(
            &[GroupRead {
                pack: i2,
                ranges: vec![r2[0]],
            }],
            &mut out,
        )
        .unwrap();
    assert_eq!(srv.state.lock().unwrap().r2_range_gets, 1);
    assert_eq!(srv.state.lock().unwrap().r2_whole_gets, 0);
    assert_eq!(pack_disk_count(dir_b.path()), 0);
    match &out[0] {
        GroupReadAnswer::Ranges(s) => assert_eq!(
            s[0].as_slice(),
            &b2[r2[0].offset..r2[0].offset + r2[0].length]
        ),
        _ => panic!("expected Ranges"),
    }

    // 2. Repeated accesses on Pack 1:
    // Touch 1 (group 0) -> Range GET
    handles_b
        .storage
        .read_groups(
            &[GroupRead {
                pack: i1,
                ranges: vec![r1[0]],
            }],
            &mut out,
        )
        .unwrap();
    assert_eq!(srv.state.lock().unwrap().r2_range_gets, 2);
    assert_eq!(srv.state.lock().unwrap().r2_whole_gets, 0);

    // Touch 2 (group 1) -> promotes to Whole GET & writes to PackCache!
    handles_b
        .storage
        .read_groups(
            &[GroupRead {
                pack: i1,
                ranges: vec![r1[1]],
            }],
            &mut out,
        )
        .unwrap();
    assert_eq!(srv.state.lock().unwrap().r2_whole_gets, 1);
    assert_eq!(pack_disk_count(dir_b.path()), 1);

    // Touches 3..6 (groups 2..5) -> 100% PackCache hits, ZERO R2 GETs!
    let gets_before = srv.state.lock().unwrap().r2_gets;
    for g in 2..6 {
        handles_b
            .storage
            .read_groups(
                &[GroupRead {
                    pack: i1,
                    ranges: vec![r1[g]],
                }],
                &mut out,
            )
            .unwrap();
        match &out[0] {
            GroupReadAnswer::Ranges(s) => {
                assert_eq!(
                    s[0].as_slice(),
                    &b1[r1[g].offset..r1[g].offset + r1[g].length]
                );
            }
            _ => panic!("expected Ranges"),
        }
    }
    assert_eq!(
        srv.state.lock().unwrap().r2_gets,
        gets_before,
        "touches 3..6 after promotion must be served from PackCache with 0 R2 GETs"
    );
    handles_b.close();
}

#[test]
fn corrupt_and_truncated_responses_never_enter_cache_and_retry_succeeds() {
    let srv = TestServers::start();
    let dir_a = TempDir::new("corrupt-a");
    let sel_a = make_selection(&srv, dir_a.path(), 0);
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"coord-corrupt".to_vec(),
        cursor_key: [0x44; 32],
    };
    let handles_a = CloudflareHandles::create(&sel_a, StoragePolicy::default(), &cfg).unwrap();
    let resv = handles_a
        .storage
        .reserve(Reserve {
            packs: 2,
            ordinals: 0,
        })
        .unwrap();
    let (p1, _, b1) = build_pack(
        resv.first_pack_id,
        PackDomain::Metadata,
        PackLane::Ordinary,
        2,
        4096,
        0x61,
    );
    let (p2, _, b2) = build_pack(
        resv.first_pack_id + 1,
        PackDomain::Metadata,
        PackLane::Ordinary,
        2,
        4096,
        0x72,
    );
    handles_a
        .storage
        .publish(&Publication {
            packs: vec![p1, p2],
            ..Publication::default()
        })
        .unwrap();
    handles_a.close();

    // 1. Inject 1 corrupt response followed by 1 truncated response on foreground read_packs.
    {
        let mut st = srv.state.lock().unwrap();
        st.corrupt_remaining = 1;
        st.truncate_remaining = 1;
    }
    let dir_b = TempDir::new("corrupt-b");
    let sel_b = make_selection(&srv, dir_b.path(), 0);
    let handles_b =
        CloudflareHandles::open_read_only(&sel_b, &cfg.binding_key, cfg.cursor_key).unwrap();

    let mut out = Vec::new();
    let err1 = handles_b
        .storage
        .read_packs(&[resv.first_pack_id], &mut out)
        .unwrap_err();
    assert_eq!(err1, PersistenceError::Malformed);
    assert_eq!(
        pack_disk_count(dir_b.path()),
        0,
        "corrupt pack must not enter cache"
    );

    let err2 = handles_b
        .storage
        .read_packs(&[resv.first_pack_id + 1], &mut out)
        .unwrap_err();
    assert_eq!(err2, PersistenceError::Malformed);
    assert_eq!(
        pack_disk_count(dir_b.path()),
        0,
        "truncated pack must not enter cache"
    );

    // 2. Subsequent retry must succeed and admit verified packs.
    handles_b
        .storage
        .read_packs(&[resv.first_pack_id, resv.first_pack_id + 1], &mut out)
        .unwrap();
    assert_eq!(out[0].body(), b1.as_slice());
    assert_eq!(out[1].body(), b2.as_slice());
    assert_eq!(pack_disk_count(dir_b.path()), 2);

    // 3. Background prefetch receiving corrupt data must NOT admit to cache; foreground retry succeeds.
    handles_b.close();
    let dir_c = TempDir::new("corrupt-c");
    {
        let mut st = srv.state.lock().unwrap();
        st.corrupt_remaining = 2; // corrupt prefetch attempts for both packs
    }
    let sel_c = make_selection(&srv, dir_c.path(), 16);
    let handles_c =
        CloudflareHandles::open_read_only(&sel_c, &cfg.binding_key, cfg.cursor_key).unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    while handles_c.storage.read_metrics().integrity_rejections < 2 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        pack_disk_count(dir_c.path()),
        0,
        "corrupt prefetch must never populate PackCache"
    );
    handles_c
        .storage
        .read_packs(&[resv.first_pack_id, resv.first_pack_id + 1], &mut out)
        .unwrap();
    assert_eq!(out[0].body(), b1.as_slice());
    assert_eq!(out[1].body(), b2.as_slice());
    handles_c.close();
}

#[test]
fn background_failure_and_timeout_never_stall_foreground_permanently() {
    let srv = TestServers::start();
    let dir_a = TempDir::new("bg-fail-a");
    let sel_a = make_selection(&srv, dir_a.path(), 0);
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"coord-bg-fail".to_vec(),
        cursor_key: [0x55; 32],
    };
    let handles_a = CloudflareHandles::create(&sel_a, StoragePolicy::default(), &cfg).unwrap();
    let resv = handles_a
        .storage
        .reserve(Reserve {
            packs: 1,
            ordinals: 0,
        })
        .unwrap();
    let (pack, _, body) = build_pack(
        resv.first_pack_id,
        PackDomain::Metadata,
        PackLane::Ordinary,
        2,
        4096,
        0x81,
    );
    let info = pack.info();
    handles_a
        .storage
        .publish(&Publication {
            packs: vec![pack],
            ..Publication::default()
        })
        .unwrap();
    handles_a.close();

    // Part A: Background prefetch stalls (> COALESCE_WAIT_TIMEOUT = 400ms); foreground times out and succeeds!
    let arrived = Gate::new();
    let release = Gate::new();
    let digest_hex = hex_enc(info.key.as_bytes());
    {
        let mut st = srv.state.lock().unwrap();
        st.block_get_once = Some((digest_hex.clone(), arrived.clone(), release.clone()));
    }
    let dir_b = TempDir::new("bg-timeout-b");
    let sel_b = make_selection(&srv, dir_b.path(), 16);
    let handles_b =
        CloudflareHandles::open_read_only(&sel_b, &cfg.binding_key, cfg.cursor_key).unwrap();
    arrived.wait(Duration::from_secs(3));

    let t0 = Instant::now();
    let mut out = Vec::new();
    handles_b
        .storage
        .read_packs(&[info.pack_id], &mut out)
        .unwrap();
    let elapsed = t0.elapsed();
    assert_eq!(out[0].body(), body.as_slice());
    assert!(
        elapsed >= Duration::from_millis(350) && elapsed < Duration::from_secs(3),
        "expected bounded timeout fallback (~400ms), got {elapsed:?}"
    );
    assert_eq!(handles_b.storage.read_metrics().fg_coalesced_timeouts, 1);
    release.release();
    handles_b.close();

    // Part B: Background prefetch fails immediately (HTTP 503); foreground falls back immediately!
    let arrived2 = Gate::new();
    let release2 = Gate::new();
    {
        let mut st = srv.state.lock().unwrap();
        st.fail_503_remaining = 1;
        st.block_get_once = Some((digest_hex, arrived2.clone(), release2.clone()));
    }
    let dir_c = TempDir::new("bg-503-c");
    let sel_c = make_selection(&srv, dir_c.path(), 16);
    let handles_c =
        CloudflareHandles::open_read_only(&sel_c, &cfg.binding_key, cfg.cursor_key).unwrap();
    arrived2.wait(Duration::from_secs(3));

    let st_clone = Arc::clone(&handles_c.storage);
    let fg_thread = std::thread::spawn(move || {
        let mut out = Vec::new();
        let res = st_clone.read_packs(&[info.pack_id], &mut out);
        (res, out)
    });
    wait_for_coalesced_waits(&handles_c.storage, 1);
    release2.release();

    let (res, out) = fg_thread.join().unwrap();
    res.unwrap();
    assert_eq!(out[0].body(), body.as_slice());
    assert_eq!(handles_c.storage.read_metrics().fg_coalesced_fallbacks, 1);
    handles_c.close();
}

#[test]
fn unmount_close_aborts_inflight_reads_and_waiters_without_deadlock() {
    let srv = TestServers::start();
    let dir_a = TempDir::new("unmount-a");
    let sel_a = make_selection(&srv, dir_a.path(), 0);
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"coord-unmount".to_vec(),
        cursor_key: [0x66; 32],
    };
    let handles_a = CloudflareHandles::create(&sel_a, StoragePolicy::default(), &cfg).unwrap();
    let resv = handles_a
        .storage
        .reserve(Reserve {
            packs: 1,
            ordinals: 0,
        })
        .unwrap();
    let (pack, _, _) = build_pack(
        resv.first_pack_id,
        PackDomain::Payload,
        PackLane::WholeFile,
        2,
        4096,
        0x91,
    );
    let info = pack.info();
    handles_a
        .storage
        .publish(&Publication {
            packs: vec![pack],
            ..Publication::default()
        })
        .unwrap();
    handles_a.close();

    let arrived = Gate::new();
    let release = Gate::new();
    {
        let mut st = srv.state.lock().unwrap();
        st.block_get_once = Some((
            hex_enc(info.key.as_bytes()),
            arrived.clone(),
            release.clone(),
        ));
    }

    let dir_b = TempDir::new("unmount-b");
    let sel_b = make_selection(&srv, dir_b.path(), 0);
    let handles_b =
        CloudflareHandles::open_read_only(&sel_b, &cfg.binding_key, cfg.cursor_key).unwrap();

    let st1 = Arc::clone(&handles_b.storage);
    let st2 = Arc::clone(&handles_b.storage);
    let t1 = std::thread::spawn(move || {
        let mut plan = SelectWholePlan;
        st1.read_scoped_pack(info.pack_id, &mut plan)
    });
    arrived.wait(Duration::from_secs(3));

    // Second thread joins the same in-flight slot as a waiter.
    let t2 = std::thread::spawn(move || {
        let mut out = Vec::new();
        st2.read_packs(&[info.pack_id], &mut out)
    });
    wait_for_coalesced_waits(&handles_b.storage, 1);

    // Unmount/close aborts waiters immediately without waiting for release!
    let t_close = Instant::now();
    handles_b.close();
    let res2 = t2.join().unwrap();
    assert_eq!(res2, Err(PersistenceError::BackendUnavailable));
    assert!(
        t_close.elapsed() < Duration::from_millis(300),
        "waiter must abort immediately on close()"
    );

    // Release server socket so leader thread exits cleanly too, and verify cache stays clean.
    release.release();
    let res1 = t1.join().unwrap();
    assert!(res1.is_err());
    assert_eq!(pack_disk_count(dir_b.path()), 0);
}

#[test]
fn singleton_pack_above_pack_limit_coalesces_via_disk_cache() {
    let srv = TestServers::start();
    let dir_a = TempDir::new("singleton-a");
    let sel_a = make_selection(&srv, dir_a.path(), 0);
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"coord-singleton".to_vec(),
        cursor_key: [0x77; 32],
    };
    let handles_a = CloudflareHandles::create(&sel_a, StoragePolicy::default(), &cfg).unwrap();
    let resv = handles_a
        .storage
        .reserve(Reserve {
            packs: 1,
            ordinals: 0,
        })
        .unwrap();
    let (pack, _, body) = build_pack(
        resv.first_pack_id,
        PackDomain::Payload,
        PackLane::Singleton,
        1,
        264 * 1024,
        0xa1,
    );
    assert!(body.len() > layerfs_storage::policy::PACK_LIMIT);
    let info = pack.info();
    handles_a
        .storage
        .publish(&Publication {
            packs: vec![pack],
            ..Publication::default()
        })
        .unwrap();
    handles_a.close();

    let arrived = Gate::new();
    let release = Gate::new();
    {
        let mut st = srv.state.lock().unwrap();
        st.r2_gets = 0;
        st.block_get_once = Some((
            hex_enc(info.key.as_bytes()),
            arrived.clone(),
            release.clone(),
        ));
    }

    let dir_b = TempDir::new("singleton-b");
    let sel_b = make_selection(&srv, dir_b.path(), 0);
    let handles_b =
        CloudflareHandles::open_read_only(&sel_b, &cfg.binding_key, cfg.cursor_key).unwrap();

    let st1 = Arc::clone(&handles_b.storage);
    let st2 = Arc::clone(&handles_b.storage);
    let b = std::sync::Barrier::new(2);
    std::thread::scope(|s| {
        let j1 = s.spawn(|| {
            b.wait();
            let mut out = Vec::new();
            st1.read_packs(&[info.pack_id], &mut out).unwrap();
            assert_eq!(out[0].body(), body.as_slice());
        });
        let j2 = s.spawn(|| {
            b.wait();
            arrived.wait(Duration::from_secs(3));
            let st_inner = Arc::clone(&st2);
            let rel = release.clone();
            let waiter = std::thread::spawn(move || {
                let mut out = Vec::new();
                st_inner.read_packs(&[info.pack_id], &mut out).unwrap();
                out
            });
            wait_for_coalesced_waits(&st2, 1);
            rel.release();
            let out = waiter.join().unwrap();
            assert_eq!(out[0].body(), body.as_slice());
        });
        j1.join().unwrap();
        j2.join().unwrap();
    });

    assert_eq!(
        srv.state.lock().unwrap().r2_gets,
        1,
        "concurrent reads of > PACK_LIMIT singleton pack must coalesce to 1 R2 GET"
    );
    assert_eq!(handles_b.storage.read_metrics().fg_coalesced_hits, 1);
    handles_b.close();
}

#[test]
fn high_coverage_second_read_promotes_while_tiny_sparse_stays_range() {
    let srv = TestServers::start();
    let dir_a = TempDir::new("hi-cov-a");
    let sel_a = make_selection(&srv, dir_a.path(), 0);
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"coord-hi-cov".to_vec(),
        cursor_key: [0x88; 32],
    };
    let handles_a = CloudflareHandles::create(&sel_a, StoragePolicy::default(), &cfg).unwrap();
    let resv = handles_a
        .storage
        .reserve(Reserve {
            packs: 2,
            ordinals: 0,
        })
        .unwrap();
    // Pack 1: 8 groups (~192 KiB). Touch 1 reads groups 0..5 (>50% in 1 coalesced span), Touch 2 reads group 6 (~75% total) -> must promote!
    let (p1, r1, b1) = build_pack(
        resv.first_pack_id,
        PackDomain::Payload,
        PackLane::WholeFile,
        8,
        24 * 1024,
        0x11,
    );
    // Pack 2: 16 groups (~160 KiB). Touch 1 & Touch 2 each read 1 tiny group (~6.25% each, ~12.5% total) -> must stay Range!
    let (p2, r2, b2) = build_pack(
        resv.first_pack_id + 1,
        PackDomain::Payload,
        PackLane::WholeFile,
        16,
        10 * 1024,
        0x22,
    );
    let i1 = p1.info();
    let i2 = p2.info();
    handles_a
        .storage
        .publish(&Publication {
            packs: vec![p1, p2],
            ..Publication::default()
        })
        .unwrap();
    handles_a.close();

    {
        let mut st = srv.state.lock().unwrap();
        st.r2_gets = 0;
        st.r2_whole_gets = 0;
        st.r2_range_gets = 0;
    }

    let dir_b = TempDir::new("hi-cov-b");
    let sel_b = make_selection(&srv, dir_b.path(), 0);
    let handles_b =
        CloudflareHandles::open_read_only(&sel_b, &cfg.binding_key, cfg.cursor_key).unwrap();
    let mut out = Vec::new();

    // Pack 1 Touch 1: single contiguous merged span covering groups 0..5 (>50%, <100%) -> Range GET.
    handles_b
        .storage
        .read_groups(
            &[GroupRead {
                pack: i1,
                ranges: r1[0..5].to_vec(),
            }],
            &mut out,
        )
        .unwrap();
    assert_eq!(srv.state.lock().unwrap().r2_range_gets, 1);
    assert_eq!(srv.state.lock().unwrap().r2_whole_gets, 0);

    // Pack 1 Touch 2: group 5 -> combined coverage ~75% -> MUST promote to Whole GET + PackCache!
    handles_b
        .storage
        .read_groups(
            &[GroupRead {
                pack: i1,
                ranges: vec![r1[5]],
            }],
            &mut out,
        )
        .unwrap();
    match &out[0] {
        GroupReadAnswer::Ranges(s) => assert_eq!(
            s[0].as_slice(),
            &b1[r1[5].offset..r1[5].offset + r1[5].length]
        ),
        other => panic!("expected Ranges, got {other:?}"),
    }
    assert_eq!(srv.state.lock().unwrap().r2_whole_gets, 1);
    assert_eq!(pack_disk_count(dir_b.path()), 1);
    assert_eq!(
        handles_b
            .storage
            .read_metrics()
            .fg_range_to_whole_promotions,
        1
    );

    // Pack 2 Touch 1 & Touch 2: tiny sparse reads (~6.25% + ~6.25%) MUST both stay Range GETs!
    handles_b
        .storage
        .read_groups(
            &[GroupRead {
                pack: i2,
                ranges: vec![r2[0]],
            }],
            &mut out,
        )
        .unwrap();
    handles_b
        .storage
        .read_groups(
            &[GroupRead {
                pack: i2,
                ranges: vec![r2[8]],
            }],
            &mut out,
        )
        .unwrap();
    match &out[0] {
        GroupReadAnswer::Ranges(s) => assert_eq!(
            s[0].as_slice(),
            &b2[r2[8].offset..r2[8].offset + r2[8].length]
        ),
        other => panic!("expected Ranges, got {other:?}"),
    }
    assert_eq!(srv.state.lock().unwrap().r2_range_gets, 3);
    assert_eq!(srv.state.lock().unwrap().r2_whole_gets, 1);
    assert_eq!(pack_disk_count(dir_b.path()), 1);
    handles_b.close();
}

#[test]
fn singleton_pack_above_pack_limit_coalesced_range_does_not_promote_whole() {
    let srv = TestServers::start();
    let dir_a = TempDir::new("big-range-a");
    let sel_a = make_selection(&srv, dir_a.path(), 0);
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"coord-big-range".to_vec(),
        cursor_key: [0x89; 32],
    };
    let handles_a = CloudflareHandles::create(&sel_a, StoragePolicy::default(), &cfg).unwrap();
    let resv = handles_a
        .storage
        .reserve(Reserve {
            packs: 1,
            ordinals: 0,
        })
        .unwrap();
    let (pack, ranges, body) = build_pack(
        resv.first_pack_id,
        PackDomain::Payload,
        PackLane::Singleton,
        1,
        264 * 1024,
        0xb2,
    );
    assert!(body.len() > layerfs_storage::policy::PACK_LIMIT);
    let info = pack.info();
    handles_a
        .storage
        .publish(&Publication {
            packs: vec![pack],
            ..Publication::default()
        })
        .unwrap();
    handles_a.close();

    // Test 1: With disk cache enabled, an in-flight whole read coalesces a concurrent >PACK_LIMIT GroupRead
    // via PackCache OnDisk WITHOUT promoting it or issuing a duplicate GET.
    let arrived = Gate::new();
    let release = Gate::new();
    {
        let mut st = srv.state.lock().unwrap();
        st.r2_gets = 0;
        st.r2_whole_gets = 0;
        st.r2_range_gets = 0;
        st.block_get_once = Some((
            hex_enc(info.key.as_bytes()),
            arrived.clone(),
            release.clone(),
        ));
    }
    let dir_b = TempDir::new("big-range-b");
    let sel_b = make_selection(&srv, dir_b.path(), 0);
    let handles_b =
        CloudflareHandles::open_read_only(&sel_b, &cfg.binding_key, cfg.cursor_key).unwrap();
    let slice_range = PackRange {
        offset: ranges[0].offset,
        length: 4096,
    };
    let st1 = Arc::clone(&handles_b.storage);
    let st2 = Arc::clone(&handles_b.storage);
    let leader = std::thread::spawn(move || {
        let mut out = Vec::new();
        st1.read_packs(&[info.pack_id], &mut out).unwrap();
        out
    });
    arrived.wait(Duration::from_secs(3));
    let waiter = std::thread::spawn(move || {
        let mut gout = Vec::new();
        st2.read_groups(
            &[GroupRead {
                pack: info,
                ranges: vec![slice_range],
            }],
            &mut gout,
        )
        .unwrap();
        gout
    });
    wait_for_coalesced_waits(&handles_b.storage, 1);
    release.release();
    leader.join().unwrap();
    let gout = waiter.join().unwrap();
    match &gout[0] {
        GroupReadAnswer::Ranges(s) => assert_eq!(
            s[0].as_slice(),
            &body[slice_range.offset..slice_range.offset + slice_range.length]
        ),
        other => panic!("expected Ranges, got {other:?}"),
    }
    assert_eq!(srv.state.lock().unwrap().r2_gets, 1);
    assert_eq!(handles_b.storage.read_metrics().fg_coalesced_hits, 1);
    assert_eq!(
        handles_b
            .storage
            .read_metrics()
            .fg_range_to_whole_promotions,
        0
    );
    handles_b.close();

    // Test 2: With cache disabled (pack_cache_max_bytes = 0), leader completes with CompletedNoCache;
    // concurrent >PACK_LIMIT GroupRead MUST NOT promote to Whole GET on fallback — it falls back to a Range GET!
    let arrived2 = Gate::new();
    let release2 = Gate::new();
    {
        let mut st = srv.state.lock().unwrap();
        st.r2_gets = 0;
        st.r2_whole_gets = 0;
        st.r2_range_gets = 0;
        st.block_get_once = Some((
            hex_enc(info.key.as_bytes()),
            arrived2.clone(),
            release2.clone(),
        ));
    }
    let dir_c = TempDir::new("big-range-nocache");
    let mut sel_c = make_selection(&srv, dir_c.path(), 0);
    sel_c.pack_cache_max_bytes = 0;
    let handles_c =
        CloudflareHandles::open_read_only(&sel_c, &cfg.binding_key, cfg.cursor_key).unwrap();
    let st3 = Arc::clone(&handles_c.storage);
    let st4 = Arc::clone(&handles_c.storage);
    let leader2 = std::thread::spawn(move || {
        let mut out = Vec::new();
        st3.read_packs(&[info.pack_id], &mut out).unwrap();
        out
    });
    arrived2.wait(Duration::from_secs(3));
    let waiter2 = std::thread::spawn(move || {
        let mut gout = Vec::new();
        st4.read_groups(
            &[GroupRead {
                pack: info,
                ranges: vec![slice_range],
            }],
            &mut gout,
        )
        .unwrap();
        gout
    });
    wait_for_coalesced_waits(&handles_c.storage, 1);
    release2.release();
    leader2.join().unwrap();
    let gout2 = waiter2.join().unwrap();
    match &gout2[0] {
        GroupReadAnswer::Ranges(s) => assert_eq!(
            s[0].as_slice(),
            &body[slice_range.offset..slice_range.offset + slice_range.length]
        ),
        other => panic!("expected Ranges, got {other:?}"),
    }
    let st = srv.state.lock().unwrap();
    assert_eq!(
        st.r2_whole_gets, 1,
        "must NOT issue a 2nd whole GET for >PACK_LIMIT range fallback"
    );
    assert_eq!(
        st.r2_range_gets, 1,
        "fallback for >PACK_LIMIT range must use Range GET"
    );
    drop(st);
    assert_eq!(handles_c.storage.read_metrics().fg_coalesced_hits, 0);
    assert_eq!(handles_c.storage.read_metrics().fg_coalesced_fallbacks, 1);
    handles_c.close();
}

#[test]
fn pack_cache_eviction_resets_access_tracker_epoch() {
    let srv = TestServers::start();
    let dir_a = TempDir::new("evict-reset-a");
    let sel_a = make_selection(&srv, dir_a.path(), 0);
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"coord-evict-reset".to_vec(),
        cursor_key: [0x8a; 32],
    };
    let handles_a = CloudflareHandles::create(&sel_a, StoragePolicy::default(), &cfg).unwrap();
    let resv = handles_a
        .storage
        .reserve(Reserve {
            packs: 2,
            ordinals: 0,
        })
        .unwrap();
    let (p1, r1, b1) = build_pack(
        resv.first_pack_id,
        PackDomain::Payload,
        PackLane::WholeFile,
        6,
        20 * 1024,
        0xc1,
    );
    let (p2, _, b2) = build_pack(
        resv.first_pack_id + 1,
        PackDomain::Payload,
        PackLane::WholeFile,
        1,
        120 * 1024,
        0xc2,
    );
    let i1 = p1.info();
    let i2 = p2.info();
    handles_a
        .storage
        .publish(&Publication {
            packs: vec![p1, p2],
            ..Publication::default()
        })
        .unwrap();
    handles_a.close();

    {
        let mut st = srv.state.lock().unwrap();
        st.r2_gets = 0;
        st.r2_whole_gets = 0;
        st.r2_range_gets = 0;
    }
    let dir_b = TempDir::new("evict-reset-b");
    let mut sel_b = make_selection(&srv, dir_b.path(), 0);
    sel_b.pack_cache_max_bytes = 150 * 1024; // Fits 1 pack (~120 KiB), so inserting p2 evicts p1!
    let handles_b =
        CloudflareHandles::open_read_only(&sel_b, &cfg.binding_key, cfg.cursor_key).unwrap();
    let mut out = Vec::new();
    let mut packs_out = Vec::new();

    // Touch 1 & Touch 2 on Pack 1 -> promotes Pack 1 into PackCache (~120 KiB).
    handles_b
        .storage
        .read_groups(
            &[GroupRead {
                pack: i1,
                ranges: vec![r1[0]],
            }],
            &mut out,
        )
        .unwrap();
    handles_b
        .storage
        .read_groups(
            &[GroupRead {
                pack: i1,
                ranges: vec![r1[1]],
            }],
            &mut out,
        )
        .unwrap();
    assert_eq!(srv.state.lock().unwrap().r2_whole_gets, 1);
    assert_eq!(pack_disk_count(dir_b.path()), 1);

    // Reading Pack 2 whole (~120 KiB) evicts Pack 1 from PackCache.
    handles_b
        .storage
        .read_packs(&[i2.pack_id], &mut packs_out)
        .unwrap();
    assert_eq!(packs_out[0].body(), b2.as_slice());
    assert_eq!(srv.state.lock().unwrap().r2_whole_gets, 2);
    assert_eq!(pack_disk_count(dir_b.path()), 1);

    // Sparse post-eviction read on Pack 1 (1 group ~16%) MUST start at access_count=1 and stay Range!
    let whole_before = srv.state.lock().unwrap().r2_whole_gets;
    let range_before = srv.state.lock().unwrap().r2_range_gets;
    handles_b
        .storage
        .read_groups(
            &[GroupRead {
                pack: i1,
                ranges: vec![r1[2]],
            }],
            &mut out,
        )
        .unwrap();
    match &out[0] {
        GroupReadAnswer::Ranges(s) => assert_eq!(
            s[0].as_slice(),
            &b1[r1[2].offset..r1[2].offset + r1[2].length]
        ),
        other => panic!("expected Ranges, got {other:?}"),
    }
    assert_eq!(srv.state.lock().unwrap().r2_whole_gets, whole_before);
    assert_eq!(srv.state.lock().unwrap().r2_range_gets, range_before + 1);
    handles_b.close();
}

#[test]
fn cache_disabled_prefetch_skip_and_direct_cache_hit_metrics() {
    let srv = TestServers::start();
    let dir_a = TempDir::new("metrics-hit-a");
    let sel_a = make_selection(&srv, dir_a.path(), 0);
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"coord-metrics-hit".to_vec(),
        cursor_key: [0x8b; 32],
    };
    let handles_a = CloudflareHandles::create(&sel_a, StoragePolicy::default(), &cfg).unwrap();
    let resv = handles_a
        .storage
        .reserve(Reserve {
            packs: 1,
            ordinals: 0,
        })
        .unwrap();
    let (pack, ranges, body) = build_pack(
        resv.first_pack_id,
        PackDomain::Metadata,
        PackLane::Ordinary,
        2,
        16 * 1024,
        0xd3,
    );
    let info = pack.info();
    handles_a
        .storage
        .publish(&Publication {
            packs: vec![pack],
            ..Publication::default()
        })
        .unwrap();
    handles_a.close();

    // 1. With cache budget smaller than pack size, pre-flight skip must NOT count as integrity_rejection or R2 GET.
    {
        let mut st = srv.state.lock().unwrap();
        st.r2_gets = 0;
    }
    let dir_nocache = TempDir::new("metrics-nocache");
    let mut sel_nc = make_selection(&srv, dir_nocache.path(), 16);
    sel_nc.pack_cache_max_bytes = 8 * 1024;
    let handles_nc =
        CloudflareHandles::open_read_only(&sel_nc, &cfg.binding_key, cfg.cursor_key).unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while handles_nc.storage.read_metrics().bg_prefetch_skipped_active < 1
        && Instant::now() < deadline
    {
        std::thread::yield_now();
    }
    let nc_metrics = handles_nc.storage.read_metrics();
    assert!(nc_metrics.bg_prefetch_skipped_active >= 1);
    assert_eq!(nc_metrics.integrity_rejections, 0);
    assert_eq!(srv.state.lock().unwrap().r2_gets, 0);
    handles_nc.close();

    // 2. Warm PackCache cleanly, then reopen 3 fresh handles on the warm cache dir and verify
    // direct cache hits in read_packs, read_groups, and read_scoped_pack populate fg_first_read_ns > 0.
    let dir_warm = TempDir::new("metrics-warm");
    let sel_warm = make_selection(&srv, dir_warm.path(), 0);
    let h_warm =
        CloudflareHandles::open_read_only(&sel_warm, &cfg.binding_key, cfg.cursor_key).unwrap();
    let mut tmp = Vec::new();
    h_warm
        .storage
        .read_packs(&[info.pack_id], &mut tmp)
        .unwrap();
    h_warm.close();

    srv.state.lock().unwrap().r2_gets = 0;

    let h_packs =
        CloudflareHandles::open_read_only(&sel_warm, &cfg.binding_key, cfg.cursor_key).unwrap();
    let mut packs_out = Vec::new();
    h_packs
        .storage
        .read_packs(&[info.pack_id], &mut packs_out)
        .unwrap();
    assert_eq!(packs_out[0].body(), body.as_slice());
    assert!(h_packs.storage.read_metrics().fg_first_read_ns > 0);
    assert_eq!(h_packs.storage.read_metrics().fg_read_ops, 1);
    h_packs.close();

    let h_groups =
        CloudflareHandles::open_read_only(&sel_warm, &cfg.binding_key, cfg.cursor_key).unwrap();
    let mut g_out = Vec::new();
    h_groups
        .storage
        .read_groups(
            &[GroupRead {
                pack: info,
                ranges: vec![ranges[0]],
            }],
            &mut g_out,
        )
        .unwrap();
    assert!(h_groups.storage.read_metrics().fg_first_read_ns > 0);
    assert_eq!(h_groups.storage.read_metrics().fg_read_ops, 1);
    h_groups.close();

    let h_scoped =
        CloudflareHandles::open_read_only(&sel_warm, &cfg.binding_key, cfg.cursor_key).unwrap();
    let mut plan = SelectWholePlan;
    let acq = h_scoped
        .storage
        .read_scoped_pack(info.pack_id, &mut plan)
        .unwrap();
    match acq {
        layerfs_storage::port::AcquiredPackRead::Whole(pack) => {
            assert_eq!(pack.body(), body.as_slice());
        }
        _ => panic!("expected AcquiredPackRead::Whole"),
    }
    assert!(h_scoped.storage.read_metrics().fg_first_read_ns > 0);
    assert_eq!(h_scoped.storage.read_metrics().fg_read_ops, 1);
    assert_eq!(srv.state.lock().unwrap().r2_gets, 0);
    h_scoped.close();
}
