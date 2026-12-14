//! Regression tests for Cloudflare Store probe caching, invalidation,
//! One-Attempt timeouts, credential/JWT expiry, binding/catalog-version changes,
//! dry-run/doctor cache bypass, and /v1/open reuse during connect.
use layerfs_home::names::StoreName;
use layerfs_persistence::diagnostic::Options;
use layerfs_persistence::CloudflareHandles;
use layerfs_protocol::sdk::{hex, SdkValue};
use layerfs_store::admin::record::store::StoreRecord;
use layerfs_store::backend::cloudflare::check::{
    check, check_cached, diagnose_store_reach, ANOTHER_STORE,
};
use layerfs_store::backend::cloudflare::connect::{connect_or_update, disconnect, StoreConnect};
use layerfs_store::backend::cloudflare::open;
use layerfs_store::backend::cloudflare::probe_cache::{self, jwt_expired_at, PROBE_TTL_MS_ENV};
use layerfs_store::LEASES;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn temp_root(tag: &str) -> PathBuf {
    let base = std::env::var_os("LAYERFS_TEST_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join(format!(
        "lfs-cf-dedupe-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn read_http_request(stream: &mut std::net::TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end;
    loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            head_end = pos + 4;
            break;
        }
    }
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let content_len = head
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("content-length") {
                v.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while buf.len() < head_end + content_len {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let first_line = head.lines().next().unwrap_or("").to_owned();
    let body = buf[head_end..].to_vec();
    Some((first_line, head, body))
}

#[derive(Default)]
struct ServerState {
    initialized: bool,
    binding_key: String,
    catalog_id: String,
    incarnation: i64,
    r2_prefix: String,
    head_seq: u64,
    health_status: u16,
    health_delay_ms: u64,
    sync_entries_json: String,
    requests: Vec<String>,
}

impl ServerState {
    fn count(&self, substr: &str) -> usize {
        self.requests.iter().filter(|r| r.contains(substr)).count()
    }
}

fn spawn_mock_cf(
    initial: ServerState,
    max_conns: usize,
) -> (String, Arc<Mutex<ServerState>>, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(Mutex::new(initial));
    let state_bg = Arc::clone(&state);
    let handle = std::thread::Builder::new()
        .name("mock-cf-dedupe".to_owned())
        .spawn(move || {
            for _ in 0..max_conns {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let st_conn = Arc::clone(&state_bg);
                let _ = std::thread::spawn(move || {
                    while let Some((first_line, _head, body)) = read_http_request(&mut stream) {
                        let target = first_line.split_whitespace().nth(1).unwrap_or("").to_owned();
                        let delay_ms = {
                            let mut st = st_conn.lock().unwrap();
                            st.requests.push(target.clone());
                            if target.contains("/v1/health") {
                                st.health_delay_ms
                            } else {
                                0
                            }
                        };
                        if delay_ms > 0 {
                            std::thread::sleep(Duration::from_millis(delay_ms));
                        }
                        let (status, ct, resp_body) = {
                            let mut st = st_conn.lock().unwrap();
                            if target.contains("/v1/health") {
                                if st.health_status == 401 || st.health_status == 403 {
                                    let st_line = if st.health_status == 401 {
                                        "401 Unauthorized"
                                    } else {
                                        "403 Forbidden"
                                    };
                                    (
                                        st_line,
                                        "application/json",
                                        r#"{"error":{"code":"unauthorized","message":"expired"}}"#
                                            .to_owned(),
                                    )
                                } else {
                                    (
                                        "200 OK",
                                        "application/json",
                                        r#"{"ok":true,"server_version":"layerfs-cf/1"}"#.to_owned(),
                                    )
                                }
                            } else if target.contains("/cdn-cgi/local/r2/s3") {
                                (
                                    "200 OK",
                                    "application/xml",
                                    r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>layerfs-packs</Name><KeyCount>0</KeyCount><MaxKeys>1</MaxKeys><IsTruncated>false</IsTruncated></ListBucketResult>"#.to_owned(),
                                )
                            } else if target.contains("/v1/open") {
                                if !st.initialized {
                                    (
                                        "404 Not Found",
                                        "application/json",
                                        r#"{"error":{"code":"not_found","message":"uninitialized"},"uninitialized":true}"#.to_owned(),
                                    )
                                } else {
                                    let inc = st.incarnation.max(1);
                                    (
                                        "200 OK",
                                        "application/json",
                                        format!(
                                            r#"{{"ok":true,"schema_version":1,"catalog_id":"{}","binding_key":"{}","incarnation":{inc},"r2_prefix":"{}","head_seq":{},"snapshot_seq":0,"snapshot_key":null,"compacted_seq":0,"history_meta":{{"catalog_id":"{}","catalog_incarnation":{inc},"binding_key":"{}","identity_format":3,"schema_version":1,"next_history_serial":1,"schema_source":"cloudflare/1","schema_definition":"layerfs-cf/1"}},"store_policy":{{"schema_version":1,"format_profile":1,"small_file_threshold_bytes":131072,"whole_file_delta_max_depth":8,"chunk_delta_max_depth":8,"metadata_delta_max_depth":8,"next_pack_id":1,"next_ordinal":1,"trace_salt":"{}"}}}}"#,
                                            st.catalog_id,
                                            st.binding_key,
                                            st.r2_prefix,
                                            st.head_seq,
                                            st.catalog_id,
                                            st.binding_key,
                                            "11".repeat(32),
                                        ),
                                    )
                                }
                            } else if target.contains("/v1/init") {
                                let text = String::from_utf8_lossy(&body);
                                let parsed = layerfs_home::json::parse(&text).unwrap();
                                st.initialized = true;
                                st.incarnation = 1;
                                st.binding_key = parsed.get_text("binding_key").unwrap().to_owned();
                                st.catalog_id = parsed.get_text("catalog_id").unwrap().to_owned();
                                st.r2_prefix = parsed.get_text("r2_prefix").unwrap_or("").to_owned();
                                (
                                    "200 OK",
                                    "application/json",
                                    format!(
                                        r#"{{"ok":true,"catalog_id":"{}","incarnation":1,"r2_prefix":"{}","head_seq":0}}"#,
                                        st.catalog_id, st.r2_prefix
                                    ),
                                )
                            } else if target.contains("/v1/sync") {
                                let inc = st.incarnation.max(1);
                                let entries = if st.sync_entries_json.is_empty() {
                                    "[]"
                                } else {
                                    st.sync_entries_json.as_str()
                                };
                                (
                                    "200 OK",
                                    "application/json",
                                    format!(
                                        r#"{{"head_seq":{},"incarnation":{inc},"snapshot_seq":0,"snapshot_key":null,"entries":{entries},"has_more":false}}"#,
                                        st.head_seq
                                    ),
                                )
                            } else {
                                ("404 Not Found", "application/json", "{}".to_owned())
                            }
                        };
                        let reply = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{resp_body}",
                            resp_body.len()
                        );
                        if stream.write_all(reply.as_bytes()).is_err() {
                            break;
                        }
                        let _ = stream.flush();
                    }
                });
            }
        })
        .unwrap();
    (format!("127.0.0.1:{port}"), state, handle)
}

fn connect_url(addr: &str, store_key: &str, prefix: &str) -> String {
    format!(
        "cloudflare+http://{addr}/stores/{store_key}?r2=http://{addr}/cdn-cgi/local/r2/s3&bucket=layerfs-packs&prefix={prefix}"
    )
}

fn make_store(home: &std::path::Path, url: &str, token: &str) -> StoreRecord {
    connect_or_update(
        home,
        &StoreConnect {
            store: StoreName::parse("cfshop").unwrap(),
            url: url.to_owned(),
            user: Some("r2-akid-1".to_owned()),
            password: Some(format!(
                r#"{{"worker_token":"{token}","r2_secret_key":"r2-secret-1"}}"#
            )),
            synchronous_commit: None,
            dry_run: false,
        },
    )
    .unwrap();
    StoreRecord::of(home, "cfshop").unwrap()
}

#[test]
fn probe_cache_reused_when_matching_and_no_plaintext_secrets_stored() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::remove_var(PROBE_TTL_MS_ENV);

    let (addr, state, _srv) = spawn_mock_cf(ServerState::default(), 32);
    let home = temp_root("reuse");
    layerfs_home::disk::layout::create(&home).unwrap();
    let url = connect_url(&addr, "cfshop", "shop");
    let secret_tok = "tok-super-secret-value";
    let record = make_store(&home, &url, secret_tok);
    let sel = open::selection(&home, &record).unwrap();

    // Verify connect populated probe_cache.json with 0600 mode and NO plaintext secrets.
    let cache_file = probe_cache::cache_path(&sel.cache_dir, &sel.store_key);
    assert!(
        cache_file.exists(),
        "connect should populate probe_cache.json"
    );
    let mode = std::fs::metadata(&cache_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let raw_cache = std::fs::read_to_string(&cache_file).unwrap();
    assert!(!raw_cache.contains(secret_tok));
    assert!(!raw_cache.contains("r2-secret-1"));

    let before_health = state.lock().unwrap().count("/v1/health");
    let before_open = state.lock().unwrap().count("/v1/open");
    let before_r2 = state.lock().unwrap().count("/cdn-cgi/local/r2/s3");
    assert_eq!(
        before_health,
        1,
        "requests: {:?}",
        state.lock().unwrap().requests
    );
    assert_eq!(
        before_open, 2,
        "uninitialized connect sends discover(404) + create open(200)"
    );
    assert_eq!(before_r2, 1);

    // check_cached MUST hit cache (0 remote HTTP calls).
    let cached = check_cached(&record, &sel).unwrap();
    assert_eq!(cached.get_text("server_version"), Some("layerfs-cf/1"));
    assert_eq!(state.lock().unwrap().count("/v1/health"), before_health);
    assert_eq!(state.lock().unwrap().count("/v1/open"), before_open);
    assert_eq!(
        state.lock().unwrap().count("/cdn-cgi/local/r2/s3"),
        before_r2
    );

    // Explicit live `check` and `diagnose_store_reach` (doctor) MUST bypass cache.
    check(&record, &sel).unwrap();
    assert_eq!(state.lock().unwrap().count("/v1/health"), 2);
    let mut obs = Vec::new();
    diagnose_store_reach(&home, &record, Options::default(), true, &mut |o| {
        obs.push(o)
    })
    .unwrap();
    assert_eq!(state.lock().unwrap().count("/v1/health"), 3);

    // Credential rotation via connect_or_update invalidates old cache / mismatches old token.
    connect_or_update(
        &home,
        &StoreConnect {
            store: StoreName::parse("cfshop").unwrap(),
            url: url.clone(),
            user: None,
            password: Some(
                r#"{"worker_token":"tok-rotated-2","r2_secret_key":"r2-secret-1"}"#.to_owned(),
            ),
            synchronous_commit: None,
            dry_run: false,
        },
    )
    .unwrap();
    let rotated_record = StoreRecord::of(&home, "cfshop").unwrap();
    let rotated_sel = open::selection(&home, &rotated_record).unwrap();
    assert!(
        probe_cache::lookup_valid(&rotated_record, &rotated_sel).is_none(),
        "credential rotation must invalidate prior probe_cache"
    );

    let _ = disconnect(&home, &StoreName::parse("cfshop").unwrap(), LEASES);
    assert!(
        !cache_file.exists(),
        "disconnect must invalidate probe_cache.json"
    );
    std::fs::remove_dir_all(&home).unwrap();
}

#[test]
fn probe_cache_expires_on_ttl_and_jwt_exp() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (addr, state, _srv) = spawn_mock_cf(ServerState::default(), 32);
    let home = temp_root("ttl-jwt");
    layerfs_home::disk::layout::create(&home).unwrap();
    let url = connect_url(&addr, "cfshop", "shop");
    let record = make_store(&home, &url, "tok-1");
    let sel = open::selection(&home, &record).unwrap();

    // TTL expiry forces fresh live probe.
    std::env::set_var(PROBE_TTL_MS_ENV, "15");
    std::thread::sleep(Duration::from_millis(35));
    let before = state.lock().unwrap().count("/v1/health");
    check_cached(&record, &sel).unwrap();
    assert_eq!(state.lock().unwrap().count("/v1/health"), before + 1);
    std::env::remove_var(PROBE_TTL_MS_ENV);

    // JWT exp check: expired vs future.
    // {"alg":"none"} = eyJhbGciOiJub25lIn0
    // {"exp":1000} = eyJleHAiOjEwMDB9
    assert!(jwt_expired_at(
        "eyJhbGciOiJub25lIn0.eyJleHAiOjEwMDB9.sig",
        2_000_000
    ));
    // {"exp":4102444800} = eyJleHAiOjQxMDI0NDQ4MDB9 (year 2100)
    assert!(!jwt_expired_at(
        "eyJhbGciOiJub25lIn0.eyJleHAiOjQxMDI0NDQ4MDB9.sig",
        2_000_000
    ));

    let mut expired_sel = sel.clone();
    expired_sel.worker_token = "eyJhbGciOiJub25lIn0.eyJleHAiOjEwMDB9.sig".to_owned();
    assert!(probe_cache::lookup_valid(&record, &expired_sel).is_none());

    std::fs::remove_dir_all(&home).unwrap();
}

#[test]
fn probe_cache_invalidates_on_401_binding_prefix_catalog_and_timeout() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::remove_var(PROBE_TTL_MS_ENV);

    let (addr, state, _srv) = spawn_mock_cf(ServerState::default(), 48);
    let home = temp_root("invalidations");
    layerfs_home::disk::layout::create(&home).unwrap();
    let url = connect_url(&addr, "cfshop", "shop");
    let record = make_store(&home, &url, "tok-1");
    let sel = open::selection(&home, &record).unwrap();
    let cache_file = probe_cache::cache_path(&sel.cache_dir, &sel.store_key);
    assert!(cache_file.exists());

    // 1. Prefix mismatch on selection misses cache; live probe refuses and invalidates.
    let mut bad_prefix = sel.clone();
    bad_prefix.r2.prefix = "wrong-prefix".to_owned();
    let err = check_cached(&record, &bad_prefix).unwrap_err();
    assert_eq!(err.code, "Unavailable");
    assert!(!cache_file.exists());

    // Repopulate cache via live check.
    check_cached(&record, &sel).unwrap();
    assert!(cache_file.exists());

    // 2. Remote binding change -> live check refuses ANOTHER_STORE and invalidates cache.
    state.lock().unwrap().binding_key = "ff".repeat(32);
    let err = check(&record, &sel).unwrap_err();
    assert_eq!(err.code, "Unavailable");
    assert!(err.message.contains(ANOTHER_STORE));
    assert!(!cache_file.exists());

    // Restore binding and repopulate cache.
    state.lock().unwrap().binding_key = hex(record.binding().unwrap());
    check_cached(&record, &sel).unwrap();
    assert!(cache_file.exists());

    // 3. Server 401 -> live check maps Denied and invalidates cache.
    state.lock().unwrap().health_status = 401;
    let err = check(&record, &sel).unwrap_err();
    assert_eq!(err.code, "Denied");
    assert!(!cache_file.exists());
    state.lock().unwrap().health_status = 200;

    // Repopulate cache, then test One-Attempt timeout invalidation.
    check_cached(&record, &sel).unwrap();
    assert!(cache_file.exists());
    let before_health = state.lock().unwrap().count("/v1/health");
    state.lock().unwrap().health_delay_ms = 200;
    let mut short_sel = sel.clone();
    short_sel.io_timeout = Duration::from_millis(40);
    let err = check(&record, &short_sel).unwrap_err();
    assert_eq!(err.code, "Unavailable");
    assert_eq!(
        state.lock().unwrap().count("/v1/health"),
        before_health + 1,
        "One-Attempt Rule: timed-out probe must not retry"
    );
    assert!(!cache_file.exists(), "timeout must invalidate probe cache");
    state.lock().unwrap().health_delay_ms = 0;

    // 4. LocalCatalog incarnation / catalog_id mismatch invalidates probe cache automatically.
    let h = CloudflareHandles::open_read_only(&sel, record.binding().unwrap(), [9u8; 32]).unwrap();
    h.close();
    let (_, cid_bytes, local_inc, local_prefix) =
        CloudflareHandles::cached_catalog_state(&sel.cache_dir, &sel.store_key).unwrap();
    assert_eq!(local_inc, 1);
    probe_cache::store(
        &record,
        &sel,
        record.binding().unwrap(),
        &probe_cache::ProbeCatalogVersion {
            catalog_id: hex(&cid_bytes),
            incarnation: local_inc + 1,
            schema_version: 1,
            r2_prefix: local_prefix,
        },
        "layerfs-cf/1",
        1,
    );
    assert!(cache_file.exists());
    assert!(
        probe_cache::lookup_valid(&record, &sel).is_none(),
        "incarnation mismatch between probe_cache and LocalCatalog must miss and invalidate"
    );
    assert!(!cache_file.exists());

    std::fs::remove_dir_all(&home).unwrap();
}

#[test]
fn connect_existing_reuses_probe_open_reply_and_reports_live_branches_only() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::remove_var(PROBE_TTL_MS_ENV);

    let binding = vec![0x42u8; 32];
    let binding_hex = hex(&binding);
    let cid = layerfs_history::CatalogId::derive(&binding).unwrap();
    let cid_hex = hex(&cid.to_bytes());
    let stack_bytes = [0x31, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let stack_id = layerfs_history::LayerStackId::from_bytes(stack_bytes).unwrap();
    let root_obj = layerfs_content::ObjectId::from_bytes(&[0xaa; 32]).unwrap();
    let layer_id = layerfs_history::LayerId::derive(stack_id, None, root_obj);
    let stack_hex = hex(&stack_bytes);
    let layer_hex = hex(layer_id.as_slice());
    let root_hex = hex(&[0xaa; 32]);
    let scope_hex = hex(&[0xbb; 32]);
    let profile_hex = hex(&[0xcc; 32]);
    let main_branch_hex = hex(&[0x11, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    let feat_branch_hex = hex(&[0x11, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    let retired_branch_hex = hex(&[0x11, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);

    let entries = format!(
        r#"[
          {{"seq":1,"kind":"initialize_layerstack","ts_ms":1000,"payload":{{"layer_stack":{{"id":"{stack_hex}","name":"app","scope":"{scope_hex}","profile":"{profile_hex}","head_layer":"{layer_hex}"}},"genesis_layer":{{"layer_id":"{layer_hex}","layer_stack_id":"{stack_hex}","root_id":"{root_hex}","logical":0,"history_serial":1}}}}}},
          {{"seq":2,"kind":"fork","ts_ms":1001,"payload":{{"snapshot":{{"branch":{{"id":"{main_branch_hex}","stack":"{stack_hex}","name":"main","base_layer":"{layer_hex}","head_commit":null,"forked_from":"{layer_hex}"}},"head_root":null,"base_root":"{root_hex}","effective_root":"{root_hex}","scope":"{scope_hex}","profile":"{profile_hex}"}}}}}},
          {{"seq":3,"kind":"fork","ts_ms":1002,"payload":{{"snapshot":{{"branch":{{"id":"{feat_branch_hex}","stack":"{stack_hex}","name":"feature","base_layer":"{layer_hex}","head_commit":null,"forked_from":"{layer_hex}"}},"head_root":null,"base_root":"{root_hex}","effective_root":"{root_hex}","scope":"{scope_hex}","profile":"{profile_hex}"}}}}}},
          {{"seq":4,"kind":"fork","ts_ms":1003,"payload":{{"snapshot":{{"branch":{{"id":"{retired_branch_hex}","stack":"{stack_hex}","name":"deleted-branch","base_layer":"{layer_hex}","head_commit":null,"forked_from":"{layer_hex}"}},"head_root":null,"base_root":"{root_hex}","effective_root":"{root_hex}","scope":"{scope_hex}","profile":"{profile_hex}"}}}}}},
          {{"seq":5,"kind":"mark_branch_removed","ts_ms":1004,"payload":{{"branch_id":"{retired_branch_hex}","layer_stack_id":"{stack_hex}","removed_ms":1004,"epoch":1}}}}
        ]"#
    );

    let (addr, state, _srv) = spawn_mock_cf(
        ServerState {
            initialized: true,
            binding_key: binding_hex,
            catalog_id: cid_hex,
            incarnation: 1,
            r2_prefix: "shop".to_owned(),
            head_seq: 5,
            sync_entries_json: entries,
            ..Default::default()
        },
        16,
    );

    let home = temp_root("connect-reuse");
    layerfs_home::disk::layout::create(&home).unwrap();
    let url = connect_url(&addr, "cfshop", "shop");
    let reply = connect_or_update(
        &home,
        &StoreConnect {
            store: StoreName::parse("cfshop").unwrap(),
            url,
            user: Some("r2-akid-1".to_owned()),
            password: Some(r#"{"worker_token":"tok-1","r2_secret_key":"r2-secret-1"}"#.to_owned()),
            synchronous_commit: None,
            dry_run: false,
        },
    )
    .unwrap();

    // Must reuse /v1/open from probe (exactly 1 /v1/open, NOT 2!) and 1 /v1/health + 1 /v1/sync.
    let st = state.lock().unwrap();
    assert_eq!(st.count("/v1/health"), 1, "requests: {:?}", st.requests);
    assert_eq!(
        st.count("/v1/open"),
        1,
        "store connect must reuse probe /v1/open: {:?}",
        st.requests
    );
    assert_eq!(st.count("/v1/sync"), 1);
    assert_eq!(st.count("/cdn-cgi/local/r2/s3"), 1);
    drop(st);

    // Must report live branches ONLY ("feature", "main") — NOT "deleted-branch".
    let branches = reply.get("branches").expect("branches field present");
    let app_branches = branches.get("app").expect("app project in branches");
    let SdkValue::List(items) = app_branches else {
        panic!("expected list for branches.app, got {app_branches:?}");
    };
    let names: Vec<&str> = items
        .iter()
        .filter_map(|v| match v {
            SdkValue::Text(s) => Some(s.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(names, vec!["feature", "main"]);

    std::fs::remove_dir_all(&home).unwrap();
}
