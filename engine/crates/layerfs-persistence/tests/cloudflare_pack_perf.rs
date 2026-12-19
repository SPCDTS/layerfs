//! Performance and counter harness for Cloudflare R2 & PackCache data plane.
//! Exercises write-through seeding, warm `pread` / open-FD scaling (100 vs 1,000),
//! cold multi-pack / `> PACK_LIMIT` scoped reads, prefetch warmup, and 32-way
//! S3Client keep-alive reuse.

use layerfs_content::{ObjectId, ObjectRole};
use layerfs_history::HistoryCatalogConfig;
use layerfs_persistence::s3::{Credentials, Limits, S3Client, S3Config, DEFAULT_MAX_KEPT};
use layerfs_persistence::{CloudflareHandles, CloudflareR2Config, CloudflareSelection};
use layerfs_storage::location::{ObjectLocation, PackDomain, PackInfo};
use layerfs_storage::pack::{assemble, build_group, PackLane};
use layerfs_storage::port::{
    AcquiredPackRead, GroupRead, GroupReadAnswer, PackPersistence, PackRange, PackReadChoice,
    PackReadPlan, PersistenceError, Publication, PublishedPack, Reserve,
};
use layerfs_storage::StoragePolicy;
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
            "layerfs-pack-perf-{}-{}-{label}",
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
struct PerfServerState {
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
    do_requests: usize,
    r2_gets: usize,
    r2_range_gets: usize,
    r2_puts: usize,
    r2_accepts: usize,
    r2_delay: Duration,
}

struct PerfServers {
    worker_url: String,
    r2_endpoint: String,
    state: Arc<Mutex<PerfServerState>>,
    stop: Arc<AtomicBool>,
    do_addr: SocketAddr,
    r2_addr: SocketAddr,
    threads: Vec<JoinHandle<()>>,
}

impl PerfServers {
    fn start() -> Self {
        let state = Arc::new(Mutex::new(PerfServerState {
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

impl Drop for PerfServers {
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
    state: Arc<Mutex<PerfServerState>>,
    stop: Arc<AtomicBool>,
    is_do: bool,
) -> JoinHandle<()> {
    std::thread::spawn(move || {
        while !stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((stream, _)) => {
                    if !is_do {
                        state.lock().unwrap().r2_accepts += 1;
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
    state: Arc<Mutex<PerfServerState>>,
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

        if !is_do {
            let delay = state.lock().unwrap().r2_delay;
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
    state: &Arc<Mutex<PerfServerState>>,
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
            st.r2_gets += 1;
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
            (200, "application/octet-stream", Vec::new(), data.clone())
        }
        _ => (404, "text/plain", Vec::new(), Vec::new()),
    }
}

fn dispatch_do(
    target: &str,
    body: &[u8],
    state: &Arc<Mutex<PerfServerState>>,
) -> (u16, &'static str, Vec<(&'static str, String)>, Vec<u8>) {
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let v1_path = path.find("/v1/").map(|i| &path[i..]).unwrap_or(path);
    let body_str = std::str::from_utf8(body).unwrap_or("{}");
    let mut st = state.lock().unwrap();
    st.do_requests += 1;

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
                r#"{{"ok":true,"binding_key":"{}","catalog_id":"{}","incarnation":{},"r2_prefix":"{}","schema_version":1,"head_seq":{},"snapshot_seq":0,"compacted_seq":0,"history_meta":{{"catalog_id":"{}","catalog_incarnation":{},"binding_key":"{}","identity_format":3,"schema_version":1,"next_history_serial":1,"schema_source":"cf","schema_definition":"1"}},"store_policy":{{"schema_version":1,"format_profile":1,"small_file_threshold_bytes":131072,"whole_file_delta_max_depth":16,"chunk_delta_max_depth":16,"metadata_delta_max_depth":8,"next_pack_id":{},"next_ordinal":{},"trace_salt":"{}"}}}}"#,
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
                "{{\"type\":\"row\",\"table\":\"store_policy\",\"row\":{{\"schema_version\":1,\"format_profile\":1,\"small_file_threshold_bytes\":131072,\"whole_file_delta_max_depth\":16,\"chunk_delta_max_depth\":16,\"metadata_delta_max_depth\":8,\"next_pack_id\":{},\"next_ordinal\":{},\"trace_salt\":\"{}\"}}}}\n",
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
    use std::fmt::Write as _;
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

fn make_selection(srv: &PerfServers, cache_dir: &Path, prefetch: usize) -> CloudflareSelection {
    let mut sel = CloudflareSelection::new(
        &srv.worker_url,
        "perf-store",
        "perf-token",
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
    sel
}

fn build_multi_group_pack(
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

struct SelectRangesPlan(Option<Vec<PackRange>>);

impl PackReadPlan for SelectRangesPlan {
    fn select(
        &mut self,
        _info: PackInfo,
        _prefix: &[u8],
    ) -> Result<PackReadChoice, PersistenceError> {
        self.0
            .take()
            .map(PackReadChoice::Ranges)
            .ok_or(PersistenceError::Malformed)
    }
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

#[test]
fn perf_warm_pack_cache_two_sizes_100_vs_1000() {
    for &small_count in &[128usize, 1280usize] {
        let srv = PerfServers::start();
        let dir = TempDir::new(&format!("warm-{small_count}"));
        let sel = make_selection(&srv, dir.path(), 0);
        let cfg = HistoryCatalogConfig {
            incarnation: 1,
            binding_key: b"perf-warm-binding".to_vec(),
            cursor_key: [0x11; 32],
        };
        let handles = CloudflareHandles::create(&sel, StoragePolicy::default(), &cfg).unwrap();

        let groups_per_pack = 16usize;
        let num_packs = small_count / groups_per_pack;
        let resv = handles
            .storage
            .reserve(Reserve {
                packs: num_packs,
                ordinals: 0,
            })
            .unwrap();

        let mut packs = Vec::with_capacity(num_packs);
        let mut objects = Vec::with_capacity(small_count);
        let mut pack_specs: Vec<(i64, PackInfo, Vec<PackRange>, Vec<u8>)> =
            Vec::with_capacity(num_packs);

        for p_idx in 0..num_packs {
            let pid = resv.first_pack_id + p_idx as i64;
            let (pack, ranges, body) = build_multi_group_pack(
                pid,
                PackDomain::Metadata,
                PackLane::Ordinary,
                groups_per_pack,
                8192,
                (p_idx + 1) as u8,
            );
            let info = pack.info();
            for g in 0..groups_per_pack {
                let oid = ObjectId::for_bytes(format!("warm-{small_count}-{p_idx}-{g}").as_bytes());
                objects.push(ObjectLocation {
                    object_id: oid,
                    role: ObjectRole::InodeLeaf,
                    canonical_length: 8192,
                    pack_id: pid,
                    group_number: g,
                    record_number: 0,
                    base: None,
                });
            }
            pack_specs.push((pid, info, ranges, body));
            packs.push(pack);
        }

        let t_pub = Instant::now();
        handles
            .storage
            .publish(&Publication {
                packs,
                objects,
                ..Publication::default()
            })
            .unwrap();
        let pub_ms = t_pub.elapsed();

        let r2_gets_before = srv.state.lock().unwrap().r2_gets;

        // 1. Read every individual group via read_scoped_pack (FUSE small-file read path)
        let t_scoped = Instant::now();
        for (pid, _info, ranges, body) in &pack_specs {
            for r in ranges {
                let mut plan = SelectRangesPlan(Some(vec![*r]));
                let acquired = handles.storage.read_scoped_pack(*pid, &mut plan).unwrap();
                match acquired {
                    AcquiredPackRead::Units(u) => {
                        let parts = u.into_parts().2;
                        assert_eq!(parts[0].1.as_slice(), &body[r.offset..r.offset + r.length]);
                    }
                    _ => panic!("expected Units"),
                }
            }
        }
        let scoped_ms = t_scoped.elapsed();

        // 2. Read all ranges batched per pack via read_groups_classified (paged <= 1.5 MiB)
        let t_groups = Instant::now();
        for chunk in pack_specs.chunks(12) {
            let reads: Vec<GroupRead> = chunk
                .iter()
                .map(|(_, info, ranges, _)| GroupRead {
                    pack: *info,
                    ranges: ranges.clone(),
                })
                .collect();
            let mut ans = Vec::new();
            handles
                .storage
                .read_groups_classified(&reads, &mut ans)
                .unwrap();
            assert_eq!(ans.len(), reads.len());
            for ((_, _, ranges, body), item) in chunk.iter().zip(ans) {
                let GroupReadAnswer::Ranges(slices) = item.unwrap() else {
                    panic!("expected Ranges");
                };
                for (r, s) in ranges.iter().zip(slices) {
                    assert_eq!(s.as_slice(), &body[r.offset..r.offset + r.length]);
                }
            }
        }
        let groups_ms = t_groups.elapsed();

        let r2_gets_after = srv.state.lock().unwrap().r2_gets;
        assert_eq!(
            r2_gets_after - r2_gets_before,
            0,
            "write-through PackCache must serve 100% of Pass-1 reads with 0 R2 GETs"
        );
        eprintln!(
            "[perf warm N={small_count} packs={num_packs}] publish={pub_ms:?} scoped_{small_count}={scoped_ms:?} groups_{small_count}={groups_ms:?} r2_gets=0"
        );
        handles.close();
    }
}

#[test]
fn perf_cold_r2_singleton_and_multi_range_reads() {
    let srv = PerfServers::start();
    let dir_a = TempDir::new("cold-a");
    let sel_a = make_selection(&srv, dir_a.path(), 0);
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"perf-cold-binding".to_vec(),
        cursor_key: [0x22; 32],
    };
    let handles_a = CloudflareHandles::create(&sel_a, StoragePolicy::default(), &cfg).unwrap();

    // Publish:
    // - 1 > PACK_LIMIT singleton payload pack (264 KiB)
    // - 1 multi-group pack (8 groups * 24 KiB = ~192 KiB)
    // - 16 ordinary metadata packs (16 * 32 KiB) for multi-pack parallel GroupRead
    let total_packs = 18usize;
    let resv = handles_a
        .storage
        .reserve(Reserve {
            packs: total_packs,
            ordinals: 0,
        })
        .unwrap();

    let (singleton_pack, _sr, singleton_body) = build_multi_group_pack(
        resv.first_pack_id,
        PackDomain::Payload,
        PackLane::Singleton,
        1,
        264 * 1024,
        0x41,
    );
    assert!(singleton_body.len() > layerfs_storage::policy::PACK_LIMIT);

    let (multi_pack, multi_ranges, multi_body) = build_multi_group_pack(
        resv.first_pack_id + 1,
        PackDomain::Payload,
        PackLane::WholeFile,
        8,
        24 * 1024,
        0x52,
    );

    let mut all_packs = vec![singleton_pack, multi_pack];
    let mut ord_infos = Vec::new();
    let mut ord_bodies = Vec::new();
    for i in 0..16usize {
        let pid = resv.first_pack_id + 2 + i as i64;
        let (p, r, b) = build_multi_group_pack(
            pid,
            PackDomain::Metadata,
            PackLane::Ordinary,
            4,
            8192,
            (0x60 + i) as u8,
        );
        ord_infos.push((p.info(), r));
        ord_bodies.push(b);
        all_packs.push(p);
    }

    handles_a
        .storage
        .publish(&Publication {
            packs: all_packs,
            ..Publication::default()
        })
        .unwrap();
    handles_a.close();

    // Cold handle with 15ms R2 RTT.
    srv.state.lock().unwrap().r2_delay = Duration::from_millis(15);
    let dir_b = TempDir::new("cold-b");
    let sel_b = make_selection(&srv, dir_b.path(), 0);
    let handles_b =
        CloudflareHandles::open_read_only(&sel_b, &cfg.binding_key, cfg.cursor_key).unwrap();

    // 1. Cold read_scoped_pack on > PACK_LIMIT singleton pack
    let (g0, rg0) = {
        let st = srv.state.lock().unwrap();
        (st.r2_gets, st.r2_range_gets)
    };
    let t1 = Instant::now();
    let mut plan = SelectWholePlan;
    let res = handles_b
        .storage
        .read_scoped_pack(resv.first_pack_id, &mut plan)
        .unwrap();
    let singleton_ms = t1.elapsed();
    let AcquiredPackRead::Whole(p) = res else {
        panic!("expected Whole");
    };
    assert_eq!(p.body(), singleton_body.as_slice());
    let (g1, rg1) = {
        let st = srv.state.lock().unwrap();
        (st.r2_gets, st.r2_range_gets)
    };

    // Re-read the same singleton pack: should hit PackCache after Whole acquisition!
    let mut plan2 = SelectWholePlan;
    let res2 = handles_b
        .storage
        .read_scoped_pack(resv.first_pack_id, &mut plan2)
        .unwrap();
    let AcquiredPackRead::Whole(p2) = res2 else {
        panic!("expected Whole");
    };
    assert_eq!(p2.body(), singleton_body.as_slice());
    let g2 = srv.state.lock().unwrap().r2_gets;

    // 2. Cold read_scoped_pack on multi-group pack with 4 non-adjacent ranges
    let chosen = vec![
        multi_ranges[0],
        multi_ranges[2],
        multi_ranges[5],
        multi_ranges[7],
    ];
    let t_multi = Instant::now();
    let mut mplan = SelectRangesPlan(Some(chosen.clone()));
    let mres = handles_b
        .storage
        .read_scoped_pack(resv.first_pack_id + 1, &mut mplan)
        .unwrap();
    let multi_ms = t_multi.elapsed();
    let AcquiredPackRead::Units(mu) = mres else {
        panic!("expected Units");
    };
    for (r, (_, slice)) in chosen.iter().zip(mu.into_parts().2) {
        assert_eq!(slice.as_slice(), &multi_body[r.offset..r.offset + r.length]);
    }
    let g3 = srv.state.lock().unwrap().r2_gets;

    // 3. Cold read_groups_classified across 16 ordinary packs (2 disjoint ranges each)
    let group_reads: Vec<GroupRead> = ord_infos
        .iter()
        .map(|(info, ranges)| GroupRead {
            pack: *info,
            ranges: vec![ranges[0], ranges[3]],
        })
        .collect();
    let t_grp = Instant::now();
    let mut grp_ans = Vec::new();
    handles_b
        .storage
        .read_groups_classified(&group_reads, &mut grp_ans)
        .unwrap();
    let grp_ms = t_grp.elapsed();
    let g4 = srv.state.lock().unwrap().r2_gets;
    for (((_, ranges), body), ans) in ord_infos.iter().zip(&ord_bodies).zip(grp_ans) {
        let GroupReadAnswer::Ranges(slices) = ans.unwrap() else {
            panic!("expected Ranges");
        };
        assert_eq!(
            slices[0].as_slice(),
            &body[ranges[0].offset..ranges[0].offset + ranges[0].length]
        );
        assert_eq!(
            slices[1].as_slice(),
            &body[ranges[3].offset..ranges[3].offset + ranges[3].length]
        );
    }

    assert_eq!(
        g1 - g0,
        1,
        "singleton > PACK_LIMIT must take 1 R2 GET using cached directory"
    );
    assert_eq!(rg1 - rg0, 1, "singleton > PACK_LIMIT must take 1 range GET");
    assert_eq!(
        g2 - g1,
        0,
        "rewarm read of singleton > PACK_LIMIT must hit PackCache"
    );
    eprintln!(
        "[perf cold 15ms RTT] singleton_gets={} (range_gets={}) singleton_ms={singleton_ms:?} singleton_rewarm_gets={} multi_range_gets={} multi_range_ms={multi_ms:?} 16pack_group_gets={} 16pack_group_ms={grp_ms:?}",
        g1 - g0,
        rg1 - rg0,
        g2 - g1,
        g3 - g2,
        g4 - g3
    );
    handles_b.close();
}

#[test]
fn perf_prefetch_cold_warmup() {
    let srv = PerfServers::start();
    let dir_a = TempDir::new("pf-a");
    let sel_a = make_selection(&srv, dir_a.path(), 0);
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"perf-pf-binding".to_vec(),
        cursor_key: [0x33; 32],
    };
    let handles_a = CloudflareHandles::create(&sel_a, StoragePolicy::default(), &cfg).unwrap();

    let count = 16usize;
    let resv = handles_a
        .storage
        .reserve(Reserve {
            packs: count,
            ordinals: 0,
        })
        .unwrap();
    let mut packs = Vec::with_capacity(count);
    let mut bodies = Vec::with_capacity(count);
    for i in 0..count {
        let pid = resv.first_pack_id + i as i64;
        let (p, _, b) = build_multi_group_pack(
            pid,
            PackDomain::Metadata,
            PackLane::Ordinary,
            4,
            4096,
            (i + 1) as u8,
        );
        packs.push(p);
        bodies.push(b);
    }
    handles_a
        .storage
        .publish(&Publication {
            packs,
            ..Publication::default()
        })
        .unwrap();
    handles_a.close();

    srv.state.lock().unwrap().r2_delay = Duration::from_millis(15);
    let dir_b = TempDir::new("pf-b");
    let sel_b = make_selection(&srv, dir_b.path(), count);
    let t_open = Instant::now();
    let handles_b =
        CloudflareHandles::open_read_only(&sel_b, &cfg.binding_key, cfg.cursor_key).unwrap();

    // Poll up to 2s until background prefetch finishes caching all 16 packs.
    let deadline = Instant::now() + Duration::from_secs(2);
    while srv.state.lock().unwrap().r2_gets < count && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    // Wait briefly for final put_pack rename.
    std::thread::sleep(Duration::from_millis(30));
    let pf_ms = t_open.elapsed();
    let gets_after_pf = srv.state.lock().unwrap().r2_gets;

    let ids: Vec<i64> = (0..count).map(|i| resv.first_pack_id + i as i64).collect();
    let mut out = Vec::new();
    handles_b.storage.read_packs(&ids, &mut out).unwrap();
    assert_eq!(out.len(), count);
    for (p, b) in out.iter().zip(&bodies) {
        assert_eq!(p.body(), b.as_slice());
    }
    let gets_after_read = srv.state.lock().unwrap().r2_gets;
    eprintln!(
        "[perf prefetch 16 packs @ 15ms] warmup_ms={pf_ms:?} pf_gets={gets_after_pf} post_pf_read_gets={}",
        gets_after_read - gets_after_pf
    );
    handles_b.close();
}

#[test]
fn perf_s3_client_32_way_keepalive_wave() {
    let srv = PerfServers::start();
    let cfg = S3Config {
        endpoint: srv.r2_endpoint.clone(),
        bucket: "layerfs-packs".to_owned(),
        prefix: String::new(),
        region: "auto".to_owned(),
        credentials: Credentials {
            access_key: "ak".to_owned(),
            secret_key: "sk".to_owned(),
        },
        connect_timeout: Duration::from_secs(2),
        io_timeout: Duration::from_secs(2),
        part_size: 16 * 1024 * 1024,
        limits: Limits {
            max_file: 16 * 1024 * 1024 * 1024,
            max_request: 16 * 1024 * 1024,
            piece_size: 16 * 1024 * 1024,
        },
        allow_endpoint_path: true,
        max_kept: DEFAULT_MAX_KEPT,
        allow_tls: false,
    };
    let client = Arc::new(S3Client::new(cfg).unwrap());
    client.put_bytes("wave-obj", b"hello-32-way-wave").unwrap();
    // Ensure all 32 wave-1 requests overlap across OS thread wakeup jitter so all 32 slots warm.
    srv.state.lock().unwrap().r2_delay = Duration::from_millis(10);

    let run_wave = || {
        let bar = Arc::new(Barrier::new(32));
        std::thread::scope(|s| {
            for _ in 0..32 {
                let c = Arc::clone(&client);
                let b = Arc::clone(&bar);
                s.spawn(move || {
                    b.wait();
                    assert_eq!(c.get_bytes("wave-obj", None).unwrap(), b"hello-32-way-wave");
                });
            }
        });
    };

    let a0 = srv.state.lock().unwrap().r2_accepts;
    run_wave();
    let a1 = srv.state.lock().unwrap().r2_accepts;
    run_wave();
    let a2 = srv.state.lock().unwrap().r2_accepts;
    const {
        assert!(
            DEFAULT_MAX_KEPT >= 32,
            "DEFAULT_MAX_KEPT must cover MAX_PARALLEL_R2 (32)"
        );
    }
    assert_eq!(
        a2 - a1,
        0,
        "second 32-way wave must reuse all kept sockets with 0 new TCP accepts"
    );
    eprintln!(
        "[perf s3 32-way wave DEFAULT_MAX_KEPT={DEFAULT_MAX_KEPT}] wave1_accepts={} wave2_accepts={}",
        a1 - a0,
        a2 - a1
    );
}

#[test]
fn perf_large_singleton_repeated_range_reads_hit_pack_cache() {
    let srv = PerfServers::start();
    let dir_pub = TempDir::new("large-range-pub");
    let sel_pub = make_selection(&srv, dir_pub.path(), 0);
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"perf-large-range-binding".to_vec(),
        cursor_key: [0x44; 32],
    };
    let handles_pub = CloudflareHandles::create(&sel_pub, StoragePolicy::default(), &cfg).unwrap();

    let resv = handles_pub
        .storage
        .reserve(Reserve {
            packs: 2,
            ordinals: 0,
        })
        .unwrap();

    // 384 KiB Singleton (> PACK_LIMIT = 256 KiB, <= WHOLE_CACHE_PACK_LIMIT = 4 MiB)
    let (pack_384k, _, body_384k) = build_multi_group_pack(
        resv.first_pack_id,
        PackDomain::Payload,
        PackLane::Singleton,
        1,
        384 * 1024,
        0x71,
    );
    let info_384k = pack_384k.info();
    assert!(info_384k.length > layerfs_storage::policy::PACK_LIMIT);

    // 5 MiB Singleton (> WHOLE_CACHE_PACK_LIMIT = 4 MiB)
    let (pack_5m, _, body_5m) = build_multi_group_pack(
        resv.first_pack_id + 1,
        PackDomain::Payload,
        PackLane::Singleton,
        1,
        5 * 1024 * 1024,
        0x83,
    );
    let info_5m = pack_5m.info();
    assert!(info_5m.length > 4 * 1024 * 1024);

    handles_pub
        .storage
        .publish(&Publication {
            packs: vec![pack_384k, pack_5m],
            ..Publication::default()
        })
        .unwrap();
    handles_pub.close();

    let r_a = PackRange {
        offset: 32 * 1024,
        length: 32 * 1024,
    };
    let r_b = PackRange {
        offset: 256 * 1024,
        length: 32 * 1024,
    };
    let r_c = PackRange {
        offset: 128 * 1024,
        length: 32 * 1024,
    };

    // 1. Cold read_scoped_pack with disjoint Ranges on 384 KiB Singleton promotes whole pack to PackCache.
    let dir_scoped = TempDir::new("large-range-scoped");
    let sel_scoped = make_selection(&srv, dir_scoped.path(), 0);
    let handles_s =
        CloudflareHandles::open_read_only(&sel_scoped, &cfg.binding_key, cfg.cursor_key).unwrap();

    let g0 = srv.state.lock().unwrap().r2_gets;
    let mut plan = SelectRangesPlan(Some(vec![r_a, r_b]));
    let res = handles_s
        .storage
        .read_scoped_pack(resv.first_pack_id, &mut plan)
        .unwrap();
    let AcquiredPackRead::Units(units) = res else {
        panic!("expected Units");
    };
    let parts = units.into_parts().2;
    assert_eq!(
        parts[0].1.as_slice(),
        &body_384k[r_a.offset..r_a.offset + r_a.length]
    );
    assert_eq!(
        parts[1].1.as_slice(),
        &body_384k[r_b.offset..r_b.offset + r_b.length]
    );
    let g1 = srv.state.lock().unwrap().r2_gets;
    assert_eq!(
        g1 - g0,
        1,
        "cold range read on 384 KiB singleton must take 1 whole R2 GET"
    );

    // 5 repeated range reads (including unseen range r_c) via read_scoped_pack + read_groups_classified: 0 R2 GETs.
    for _ in 0..5 {
        let mut p_rep = SelectRangesPlan(Some(vec![r_a, r_c, r_b]));
        let rep = handles_s
            .storage
            .read_scoped_pack(resv.first_pack_id, &mut p_rep)
            .unwrap();
        let AcquiredPackRead::Units(u_rep) = rep else {
            panic!("expected Units");
        };
        let rep_parts = u_rep.into_parts().2;
        assert_eq!(
            rep_parts[1].1.as_slice(),
            &body_384k[r_c.offset..r_c.offset + r_c.length]
        );

        let mut grp_ans = Vec::new();
        handles_s
            .storage
            .read_groups_classified(
                &[GroupRead {
                    pack: info_384k,
                    ranges: vec![r_a, r_b],
                }],
                &mut grp_ans,
            )
            .unwrap();
        let GroupReadAnswer::Ranges(slices) = grp_ans.pop().unwrap().unwrap() else {
            panic!("expected Ranges");
        };
        assert_eq!(
            slices[0].as_slice(),
            &body_384k[r_a.offset..r_a.offset + r_a.length]
        );
        assert_eq!(
            slices[1].as_slice(),
            &body_384k[r_b.offset..r_b.offset + r_b.length]
        );
    }
    assert_eq!(
        srv.state.lock().unwrap().r2_gets - g1,
        0,
        "repeated range reads on 384 KiB singleton must hit PackCache with 0 R2 GETs"
    );
    handles_s.close();

    // Reopened handle on same cache_dir still hits persisted on-disk PackCache with 0 R2 GETs.
    let handles_reopen =
        CloudflareHandles::open_read_only(&sel_scoped, &cfg.binding_key, cfg.cursor_key).unwrap();
    let g_re0 = srv.state.lock().unwrap().r2_gets;
    let mut grp_re = Vec::new();
    handles_reopen
        .storage
        .read_groups_classified(
            &[GroupRead {
                pack: info_384k,
                ranges: vec![r_c],
            }],
            &mut grp_re,
        )
        .unwrap();
    assert_eq!(srv.state.lock().unwrap().r2_gets - g_re0, 0);
    handles_reopen.close();

    // 2. Cold read_groups_classified on 384 KiB Singleton + 5 MiB (> 4 MiB) Singleton.
    let dir_grp = TempDir::new("large-range-groups");
    let sel_grp = make_selection(&srv, dir_grp.path(), 0);
    let handles_g =
        CloudflareHandles::open_read_only(&sel_grp, &cfg.binding_key, cfg.cursor_key).unwrap();

    let r_5m_a = PackRange {
        offset: 64 * 1024,
        length: 32 * 1024,
    };
    let r_5m_b = PackRange {
        offset: 3 * 1024 * 1024,
        length: 32 * 1024,
    };

    let g_cold0 = srv.state.lock().unwrap().r2_gets;
    let mut cold_ans = Vec::new();
    handles_g
        .storage
        .read_groups_classified(
            &[
                GroupRead {
                    pack: info_384k,
                    ranges: vec![r_a, r_b],
                },
                GroupRead {
                    pack: info_5m,
                    ranges: vec![r_5m_a, r_5m_b],
                },
            ],
            &mut cold_ans,
        )
        .unwrap();
    assert_eq!(cold_ans.len(), 2);
    let g_cold1 = srv.state.lock().unwrap().r2_gets;
    assert_eq!(
        g_cold1 - g_cold0,
        3,
        "cold group read: 1 whole GET for 384 KiB + 2 range GETs for 5 MiB"
    );

    // Repeated reads on BOTH 384 KiB (disk PackCache) and 5 MiB (in-memory span cache) take 0 R2 GETs.
    for _ in 0..5 {
        let mut warm_ans = Vec::new();
        handles_g
            .storage
            .read_groups_classified(
                &[
                    GroupRead {
                        pack: info_384k,
                        ranges: vec![r_a, r_b],
                    },
                    GroupRead {
                        pack: info_5m,
                        ranges: vec![r_5m_a, r_5m_b],
                    },
                ],
                &mut warm_ans,
            )
            .unwrap();
        let GroupReadAnswer::Ranges(s5) = warm_ans.pop().unwrap().unwrap() else {
            panic!("expected Ranges");
        };
        assert_eq!(
            s5[0].as_slice(),
            &body_5m[r_5m_a.offset..r_5m_a.offset + r_5m_a.length]
        );
        assert_eq!(
            s5[1].as_slice(),
            &body_5m[r_5m_b.offset..r_5m_b.offset + r_5m_b.length]
        );

        let mut p5 = SelectRangesPlan(Some(vec![r_5m_a, r_5m_b]));
        let acq5 = handles_g
            .storage
            .read_scoped_pack(resv.first_pack_id + 1, &mut p5)
            .unwrap();
        let AcquiredPackRead::Units(u5) = acq5 else {
            panic!("expected Units");
        };
        let u5_parts = u5.into_parts().2;
        assert_eq!(
            u5_parts[0].1.as_slice(),
            &body_5m[r_5m_a.offset..r_5m_a.offset + r_5m_a.length]
        );
    }
    assert_eq!(
        srv.state.lock().unwrap().r2_gets - g_cold1,
        0,
        "repeated range reads on both 384 KiB and 5 MiB singletons must hit PackCache with 0 R2 GETs"
    );
    handles_g.close();
}

#[test]
fn perf_concurrent_local_catalog_8way_readers() {
    let srv = PerfServers::start();
    let dir = TempDir::new("concurrent-catalog");
    let sel = make_selection(&srv, dir.path(), 0);
    let cfg = HistoryCatalogConfig {
        incarnation: 1,
        binding_key: b"perf-concurrent-cat-binding".to_vec(),
        cursor_key: [0x55; 32],
    };
    let handles =
        Arc::new(CloudflareHandles::create(&sel, StoragePolicy::default(), &cfg).unwrap());

    let num_packs = 20usize;
    let groups_per_pack = 8usize;
    let total_objs = num_packs * groups_per_pack;
    let resv = handles
        .storage
        .reserve(Reserve {
            packs: num_packs,
            ordinals: 16,
        })
        .unwrap();

    let mut packs = Vec::with_capacity(num_packs);
    let mut objects = Vec::with_capacity(total_objs);
    let mut all_oids = Vec::with_capacity(total_objs);
    for p_idx in 0..num_packs {
        let pid = resv.first_pack_id + p_idx as i64;
        let (pack, _, _) = build_multi_group_pack(
            pid,
            PackDomain::Metadata,
            PackLane::Ordinary,
            groups_per_pack,
            2048,
            (p_idx + 1) as u8,
        );
        for g in 0..groups_per_pack {
            let oid = ObjectId::for_bytes(format!("conc-obj-{p_idx}-{g}").as_bytes());
            let base = if g > 0 {
                Some(all_oids[all_oids.len() - 1])
            } else {
                None
            };
            all_oids.push(oid);
            objects.push(ObjectLocation {
                object_id: oid,
                role: ObjectRole::InodeLeaf,
                canonical_length: 2048,
                pack_id: pid,
                group_number: g,
                record_number: 0,
                base,
            });
        }
        packs.push(pack);
    }

    handles
        .storage
        .publish(&Publication {
            packs,
            objects,
            ..Publication::default()
        })
        .unwrap();

    let (do0, r20) = {
        let st = srv.state.lock().unwrap();
        (st.do_requests, st.r2_gets)
    };
    let barrier = Arc::new(Barrier::new(8));
    let t0 = Instant::now();
    std::thread::scope(|s| {
        for tid in 0..8usize {
            let h = Arc::clone(&handles);
            let bar = Arc::clone(&barrier);
            let oids = &all_oids;
            s.spawn(move || {
                bar.wait();
                let mut rows = Vec::new();
                let mut chains = layerfs_storage::location::LocatedChains::default();
                for iter in 0..25usize {
                    let single = &oids[(tid * 17 + iter) % oids.len()..][..1];
                    h.storage.locate(single, &mut rows).unwrap();
                    assert_eq!(rows.len(), 1);

                    let batch7 = &oids[(tid * 11 + iter) % (oids.len() - 7)..][..7];
                    h.storage.locate(batch7, &mut rows).unwrap();
                    assert_eq!(rows.len(), 7);

                    let batch37 = &oids[(tid * 5 + iter) % (oids.len() - 37)..][..37];
                    h.storage
                        .locate_chains(batch37, &mut rows, &mut chains)
                        .unwrap();
                    assert_eq!(rows.len(), 37);
                }
            });
        }
    });
    let elapsed = t0.elapsed();
    let (do1, r21) = {
        let st = srv.state.lock().unwrap();
        (st.do_requests, st.r2_gets)
    };
    assert_eq!(do1 - do0, 0);
    assert_eq!(r21 - r20, 0);
    eprintln!("[perf 8-way concurrent LocalCatalog 600 tx] elapsed={elapsed:?}");
    handles.close();
}

#[test]
fn perf_s3_client_global_pool_reuses_across_client_drops() {
    let srv1 = PerfServers::start();
    let srv2 = PerfServers::start();
    let make_cfg = |endpoint: &str| S3Config {
        endpoint: endpoint.to_owned(),
        bucket: "layerfs-packs".to_owned(),
        prefix: String::new(),
        region: "auto".to_owned(),
        credentials: Credentials {
            access_key: "ak".to_owned(),
            secret_key: "sk".to_owned(),
        },
        connect_timeout: Duration::from_secs(2),
        io_timeout: Duration::from_secs(2),
        part_size: 16 * 1024 * 1024,
        limits: Limits {
            max_file: 16 * 1024 * 1024 * 1024,
            max_request: 16 * 1024 * 1024,
            piece_size: 16 * 1024 * 1024,
        },
        allow_endpoint_path: true,
        max_kept: DEFAULT_MAX_KEPT,
        allow_tls: false,
    };

    {
        let c1 = S3Client::new(make_cfg(&srv1.r2_endpoint)).unwrap();
        c1.put_bytes("global-warm", b"warm-across-drops").unwrap();
        assert_eq!(
            c1.get_bytes("global-warm", None).unwrap(),
            b"warm-across-drops"
        );
    }
    let accepts_after_c1 = srv1.state.lock().unwrap().r2_accepts;
    assert_eq!(accepts_after_c1, 1);

    // 4 consecutive S3Client lifecycles against srv1 must reuse the warm socket from GLOBAL_KEPT.
    for _ in 0..4 {
        let client = S3Client::new(make_cfg(&srv1.r2_endpoint)).unwrap();
        assert_eq!(
            client.get_bytes("global-warm", None).unwrap(),
            b"warm-across-drops"
        );
    }
    assert_eq!(
        srv1.state.lock().unwrap().r2_accepts,
        accepts_after_c1,
        "sequential S3Client instances must reuse GLOBAL_KEPT socket with 0 new accepts"
    );

    // Endpoint isolation: srv2 on a distinct port opens its own socket without stealing srv1's.
    {
        let c_other = S3Client::new(make_cfg(&srv2.r2_endpoint)).unwrap();
        c_other.put_bytes("other", b"srv2").unwrap();
        assert_eq!(c_other.get_bytes("other", None).unwrap(), b"srv2");
    }
    assert_eq!(srv2.state.lock().unwrap().r2_accepts, 1);
    assert_eq!(srv1.state.lock().unwrap().r2_accepts, accepts_after_c1);
}
