//! Gate 2 Challenger Shard 3 empirical adversarial probes for Cloudflare Stores,
//! URL/credential hygiene, lifecycle, secret redaction, and DaemonSetup checks.
use layerfs_home::names::StoreName;
use layerfs_home::reply::events::Events;
use layerfs_persistence::diagnostic::Options;
use layerfs_protocol::provision::daemon_setup::{
    DaemonLimits, DaemonSetup, KernelRoute, StoreKind,
};
use layerfs_protocol::provision::store::{R2DaemonConfig, StoreAuthority};
use layerfs_protocol::sdk::SdkValue;
use layerfs_protocol::DaemonStore;
use layerfs_store::admin::record::store::StoreRecord;
use layerfs_store::admin::status::get::{get, With};
use layerfs_store::backend::cloudflare::check::{attach, diagnose_store};
use layerfs_store::backend::cloudflare::connect::{
    connect_or_update, disconnect, StoreConnect,
};
use layerfs_store::backend::cloudflare::{address, login};
use layerfs_store::LEASES;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

fn temp_root(tag: &str) -> PathBuf {
    let base = std::env::var_os("LAYERFS_TEST_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join(format!(
        "lfs-ch3-{tag}-{}-{}",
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
struct MockState {
    initialized: bool,
    binding_key: String,
    catalog_id: String,
    r2_prefix: String,
    captured_requests: Vec<String>,
}

fn spawn_mock_cf_server(
    max_requests: usize,
) -> (u16, Arc<Mutex<MockState>>, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(Mutex::new(MockState::default()));
    let state_bg = Arc::clone(&state);
    let handle = std::thread::Builder::new()
        .name("mock-cf-server".to_owned())
        .spawn(move || {
            for _ in 0..max_requests {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let state_conn = Arc::clone(&state_bg);
                std::thread::Builder::new()
                    .name("mock-cf-conn".to_owned())
                    .spawn(move || {
                        while let Some((first_line, head, body)) = read_http_request(&mut stream) {
                            let mut st = state_conn.lock().unwrap();
                            st.captured_requests.push(head.clone());
                            let target = first_line.split_whitespace().nth(1).unwrap_or("");
                            let (status, ct, resp_body) = if target.contains("/v1/health") {
                                (
                                    "200 OK",
                                    "application/json",
                                    r#"{"ok":true,"server_version":"layerfs-cf/1"}"#.to_owned(),
                                )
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
                                    (
                                        "200 OK",
                                        "application/json",
                                        format!(
                                            r#"{{"ok":true,"schema_version":1,"catalog_id":"{}","binding_key":"{}","incarnation":1,"r2_prefix":"{}","head_seq":0,"snapshot_seq":0,"snapshot_key":null,"compacted_seq":0,"history_meta":{{"catalog_id":"{}","catalog_incarnation":1,"binding_key":"{}","identity_format":3,"schema_version":1,"next_history_serial":1,"schema_source":"cloudflare/1","schema_definition":"layerfs-cf/1"}},"store_policy":{{"schema_version":1,"format_profile":1,"small_file_threshold_bytes":131072,"whole_file_delta_max_depth":8,"chunk_delta_max_depth":8,"metadata_delta_max_depth":8,"next_pack_id":1,"next_ordinal":1,"trace_salt":"{}"}}}}"#,
                                            st.catalog_id,
                                            st.binding_key,
                                            st.r2_prefix,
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
                                (
                                    "200 OK",
                                    "application/json",
                                    r#"{"head_seq":0,"incarnation":1,"snapshot_seq":0,"snapshot_key":null,"entries":[],"has_more":false}"#.to_owned(),
                                )
                            } else if target.contains("/v1/lease/heartbeat") {
                                (
                                    "200 OK",
                                    "application/json",
                                    r#"{"ok":true,"head_seq":0}"#.to_owned(),
                                )
                            } else {
                                (
                                    "404 Not Found",
                                    "application/json",
                                    r#"{"error":{"code":"not_found","message":"unknown"}}"#.to_owned(),
                                )
                            };
                            drop(st);
                            let reply = format!(
                                "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{resp_body}",
                                resp_body.len()
                            );
                            if stream.write_all(reply.as_bytes()).is_err() {
                                break;
                            }
                            if head.to_ascii_lowercase().contains("connection: close") {
                                break;
                            }
                        }
                    })
                    .unwrap();
            }
        })
        .unwrap();
    (port, state, handle)
}

#[test]
fn probe_1_url_credential_injection_and_malformed_password_stdin() {
    let root = temp_root("p1");
    let home = root.join("home");
    layerfs_home::disk::layout::create(&home).unwrap();

    let dirty_urls = [
        "cloudflare+https://user:pass@my.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=b",
        "cloudflare+https://my.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=b#fragment",
        "cloudflare+https://my.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=b&token=abc",
        "cloudflare+https://my.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=b&secret_key=xyz",
        "cloudflare+https://my.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=b&access_key=123",
        "cloudflare+https://my.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=b&Token=abc",
        "cloudflare+https://my.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=b&%74%6f%6b%65%6e=abc",
        "cloudflare+https://my.workers.dev?r2=https://u:p@acct.r2.cloudflarestorage.com&bucket=b",
        "cloudflare+https://my.workers.dev?r2=https%3A%2F%2Facct.r2.cloudflarestorage.com%23frag&bucket=b",
        "cloudflare+https://my.workers.dev?r2=https%3A%2F%2Facct.r2.cloudflarestorage.com%3Fsecret_key%3Dxyz&bucket=b",
    ];
    for (idx, url) in dirty_urls.iter().enumerate() {
        let req = StoreConnect {
            store: StoreName::parse(&format!("s{idx}")).unwrap(),
            url: (*url).to_owned(),
            user: Some("ak".to_owned()),
            password: Some("wt-secret-999\nr2-secret-888".to_owned()),
            synchronous_commit: None,
            dry_run: false,
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("wt-secret-999"), "Debug leaked worker_token: {dbg}");
        assert!(!dbg.contains("r2-secret-888"), "Debug leaked r2_secret_key: {dbg}");
        assert!(!dbg.contains("user:pass"), "Debug leaked user:pass: {dbg}");
        assert!(!dbg.contains("token=abc"), "Debug leaked token query: {dbg}");
        let err = connect_or_update(&home, &req).unwrap_err();
        assert_eq!(err.code, "InvalidInput", "expected InvalidInput for {url}, got {err:?}");
    }

    // --synchronous_commit on must be refused
    let sync_req = StoreConnect {
        store: StoreName::parse("cfsync").unwrap(),
        url: "cloudflare+https://my.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=b".to_owned(),
        user: Some("ak".to_owned()),
        password: Some("wt\nsk".to_owned()),
        synchronous_commit: Some("on".to_owned()),
        dry_run: false,
    };
    let err = connect_or_update(&home, &sync_req).unwrap_err();
    assert_eq!(err.code, "InvalidInput");
    assert!(err.message.contains("synchronous_commit"));

    // Malformed --password-stdin: 1 line, 3 lines, bad JSON, non-string fields, empty fields
    let bad_passwords = [
        "",
        "   \n  \n",
        "only-one-line\n",
        "line1\nline2\nline3\n",
        "{not-json",
        "{}",
        r#"{"worker_token":"only-one"}"#,
        r#"{"worker_token":123,"r2_secret_key":"sk"}"#,
        r#"{"worker_token":"","r2_secret_key":"sk"}"#,
    ];
    for pw in bad_passwords {
        let err = login::parse_password_stdin(pw).unwrap_err();
        assert_eq!(err.code, "InvalidInput", "expected InvalidInput for {pw:?}");
        let req = StoreConnect {
            store: StoreName::parse("cfbadpw").unwrap(),
            url: "cloudflare+https://my.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=b".to_owned(),
            user: Some("ak".to_owned()),
            password: Some(pw.to_owned()),
            synchronous_commit: None,
            dry_run: false,
        };
        let err2 = connect_or_update(&home, &req).unwrap_err();
        assert_eq!(err2.code, "InvalidInput", "connect_or_update for {pw:?}");
    }

    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn probe_1b_path_store_key_percent_encoded_slash_bypass() {
    // Path /stores/a%2Fb must not produce store_key containing '/' (which fails DaemonStore::check later!)
    let err_path_slash = address::parse(
        "cloudflare+https://my.workers.dev/stores/a%2Fb?r2=https://acct.r2.cloudflarestorage.com&bucket=b",
        "s",
    );
    assert!(
        err_path_slash.is_err(),
        "REPRODUCED BUG: /stores/a%2Fb bypassed '/' check and parsed: {err_path_slash:?}"
    );
}

#[test]
fn probe_1c_crlf_injection_in_store_key() {
    let (port, mock_state, _srv) = spawn_mock_cf_server(4);
    let root = temp_root("p1c-key");
    let home = root.join("home");
    layerfs_home::disk::layout::create(&home).unwrap();

    let url_crlf = format!(
        "cloudflare+http://127.0.0.1:{port}?r2=http://127.0.0.1:{port}/cdn-cgi/local/r2/s3&bucket=layerfs-packs&store=foo%0d%0aX-Injected-Store:%201"
    );
    let _ = connect_or_update(
        &home,
        &StoreConnect {
            store: StoreName::parse("crlfkey").unwrap(),
            url: url_crlf,
            user: Some("ak".to_owned()),
            password: Some("wt-clean\nr2-clean".to_owned()),
            synchronous_commit: None,
            dry_run: true,
        },
    );

    let captured = mock_state.lock().unwrap().captured_requests.clone();
    std::fs::remove_dir_all(&root).unwrap();
    for req in &captured {
        assert!(
            !req.contains("X-Injected-Store:"),
            "REPRODUCED BUG: store_key HTTP header injection reached wire!\n{req}"
        );
    }

    let err_crlf_key = address::parse(
        "cloudflare+https://my.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=b&store=foo%0d%0aX-Injected:%201",
        "s",
    );
    assert!(
        err_crlf_key.is_err(),
        "REPRODUCED BUG: CRLF in store_key accepted by address::parse: {err_crlf_key:?}"
    );
}

#[test]
fn probe_1d_crlf_injection_in_worker_token() {
    let (port, mock_state, _srv) = spawn_mock_cf_server(4);
    let root = temp_root("p1d-tok");
    let home = root.join("home");
    layerfs_home::disk::layout::create(&home).unwrap();

    let url_clean = format!(
        "cloudflare+http://127.0.0.1:{port}?r2=http://127.0.0.1:{port}/cdn-cgi/local/r2/s3&bucket=layerfs-packs"
    );
    let _ = connect_or_update(
        &home,
        &StoreConnect {
            store: StoreName::parse("crlftok").unwrap(),
            url: url_clean,
            user: Some("ak".to_owned()),
            password: Some(
                r#"{"worker_token":"wt\r\nX-Injected-Token: 1","r2_secret_key":"sk"}"#.to_owned(),
            ),
            synchronous_commit: None,
            dry_run: true,
        },
    );

    let captured = mock_state.lock().unwrap().captured_requests.clone();
    std::fs::remove_dir_all(&root).unwrap();
    for req in &captured {
        assert!(
            !req.contains("X-Injected-Token:"),
            "REPRODUCED BUG: worker_token HTTP header injection reached wire!\n{req}"
        );
    }

    let err_crlf_tok = login::parse_password_stdin(
        r#"{"worker_token":"tok\r\nX-Injected: 1","r2_secret_key":"sk"}"#,
    );
    assert!(
        err_crlf_tok.is_err(),
        "REPRODUCED BUG: CRLF in JSON worker_token accepted by parse_password_stdin: {err_crlf_tok:?}"
    );
}

#[test]
fn probe_2_lifecycle_connect_get_attach_dryrun_disconnect() {
    let root = temp_root("p2");
    let home = root.join("home");
    layerfs_home::disk::layout::create(&home).unwrap();

    let (port, mock_state, _srv) = spawn_mock_cf_server(32);
    let url = format!(
        "cloudflare+http://127.0.0.1:{port}?r2=http://127.0.0.1:{port}/cdn-cgi/local/r2/s3&bucket=layerfs-packs&prefix=shop"
    );
    let worker_secret = "SUPER_SECRET_WORKER_TOKEN_98765";
    let r2_secret = "SUPER_SECRET_R2_KEY_43210";

    // 1. connect
    let connected = connect_or_update(
        &home,
        &StoreConnect {
            store: StoreName::parse("cfshop").unwrap(),
            url: url.clone(),
            user: Some("r2-akid-1".to_owned()),
            password: Some(format!(
                r#"{{"worker_token":"{worker_secret}","r2_secret_key":"{r2_secret}"}}"#
            )),
            synchronous_commit: None,
            dry_run: false,
        },
    )
    .unwrap();
    assert_eq!(connected.get("ok"), Some(&SdkValue::Bool(true)), "{connected:?}");
    assert_eq!(connected.get_text("outcome"), Some("connected"));
    assert_eq!(connected.get_text("engine"), Some("cloudflare"));
    assert_eq!(connected.get("synchronous_commit"), Some(&SdkValue::Null));

    // Verify record.json & secret/login on disk + no secret leaks
    let record_bytes =
        std::fs::read_to_string(layerfs_home::disk::paths::store_record(&home, "cfshop")).unwrap();
    assert!(!record_bytes.contains(worker_secret), "record.json leaked worker_token!");
    assert!(!record_bytes.contains(r2_secret), "record.json leaked r2_secret_key!");
    let observed_path = layerfs_home::disk::paths::store_record(&home, "cfshop")
        .with_file_name("observed.json");
    if observed_path.exists() {
        let obs = std::fs::read_to_string(&observed_path).unwrap();
        assert!(!obs.contains(worker_secret));
        assert!(!obs.contains(r2_secret));
    }

    // 2. store.get
    let mut sink = |_| {};
    let mut events = Events::new(&mut sink);
    let got = get(
        &home,
        &mut events,
        "cfshop",
        With::default(),
        &|_, _| Ok(layerfs_home::reply::state::State::Ready),
    )
    .unwrap();
    let got_str = format!("{got:?}");
    assert!(!got_str.contains(worker_secret), "store.get leaked worker_token!");
    assert!(!got_str.contains(r2_secret), "store.get leaked r2_secret_key!");
    assert_eq!(got.get_text("engine"), Some("cloudflare"));
    assert_eq!(got.get("machine"), Some(&SdkValue::Null));
    assert_eq!(got.get("profile"), Some(&SdkValue::Null));
    assert_eq!(got.get("synchronous_commit"), Some(&SdkValue::Null));
    assert_eq!(got.get("sqlite_version"), Some(&SdkValue::Null));
    assert_eq!(got.get("password_saved"), Some(&SdkValue::Bool(true)));
    assert_ne!(got.get("password_changed_at"), Some(&SdkValue::Null));
    assert_eq!(got.get_text("url"), Some(url.as_str()));
    assert_eq!(got.get_text("user"), Some("r2-akid-1"));

    // 3. store.attach (create a local machine record first so attach via with_users works)
    let machine_name = if cfg!(target_os = "macos") {
        "macos-host"
    } else {
        "linux-host"
    };
    // Write a minimal machine record or call attach directly
    let rec = StoreRecord::of(&home, "cfshop").unwrap();
    let attached = attach(&home, &StoreName::parse("cfshop").unwrap(), machine_name, rec.binding()).unwrap();
    assert!(attached);

    // 4. ADVERSARIAL PROBE: store.connect --dry-run AFTER store.attach!
    let dry = connect_or_update(
        &home,
        &StoreConnect {
            store: StoreName::parse("cfshop").unwrap(),
            url: url.clone(),
            user: None,
            password: None,
            synchronous_commit: None,
            dry_run: true,
        },
    )
    .unwrap();
    assert_eq!(dry.get_text("outcome"), Some("tested"), "{dry:?}");
    assert_eq!(
        dry.get("here").and_then(|h| h.get("ok")),
        Some(&SdkValue::Bool(true)),
        "here.ok should be true: {dry:?}"
    );
    assert_eq!(
        dry.get("ok"),
        Some(&SdkValue::Bool(true)),
        "REPRODUCED BUG: dry_run returned ok=false with attached machine: {dry:?}"
    );

    // 5. store.disconnect
    let disc = disconnect(
        &home,
        &StoreName::parse("cfshop").unwrap(),
        LEASES,
    )
    .unwrap();
    assert_eq!(disc.get("ok"), Some(&SdkValue::Bool(true)));
    assert_eq!(disc.get_text("outcome"), Some("disconnected"));
    assert!(!layerfs_home::disk::paths::store_dir(&home, "cfshop").exists());
    assert!(!home.join("secret/login/cfshop.json").exists());

    // Disconnecting again returns NotFound cleanly
    let err = disconnect(
        &home,
        &StoreName::parse("cfshop").unwrap(),
        LEASES,
    )
    .unwrap_err();
    assert_eq!(err.code, "NotFound");

    let _ = mock_state.lock().unwrap().captured_requests.len();
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn probe_2b_store_get_with_stats_on_cloudflare() {
    let root = temp_root("p2b");
    let home = root.join("home");
    layerfs_home::disk::layout::create(&home).unwrap();

    let (port, _st, _srv) = spawn_mock_cf_server(16);
    let url = format!(
        "cloudflare+http://127.0.0.1:{port}?r2=http://127.0.0.1:{port}/cdn-cgi/local/r2/s3&bucket=layerfs-packs"
    );
    connect_or_update(
        &home,
        &StoreConnect {
            store: StoreName::parse("cfstats").unwrap(),
            url,
            user: Some("ak".to_owned()),
            password: Some("wt\nsk".to_owned()),
            synchronous_commit: None,
            dry_run: false,
        },
    )
    .unwrap();

    // Verify diagnose_store passes
    let rec = StoreRecord::of(&home, "cfstats").unwrap();
    let mut obs = Vec::new();
    diagnose_store(&home, &rec, Options::default(), true, &mut |o| obs.push(o)).unwrap();
    assert_eq!(obs.len(), 3);

    // Check store.get --with format, live, stats
    let mut sink = |_| {};
    let mut events = Events::new(&mut sink);
    let got_fmt = get(
        &home,
        &mut events,
        "cfstats",
        With {
            live: true,
            stats: true,
            format: true,
        },
        &|_, _| Ok(layerfs_home::reply::state::State::Ready),
    )
    .unwrap();
    assert_eq!(
        got_fmt.get("format").and_then(|f| f.get_text("status")),
        Some("current"),
        "{got_fmt:?}"
    );
    assert_eq!(
        got_fmt.get("live").and_then(|l| l.get_text("server_version")),
        Some("layerfs-cf/1"),
        "{got_fmt:?}"
    );
    assert!(got_fmt.get("stats").is_some(), "{got_fmt:?}");

    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn probe_3_daemon_setup_root_vs_nonroot_and_redaction() {
    let base_setup = |uid: u32, gid: u32, store_key: &str| DaemonSetup {
        listen: "127.0.0.1:0".to_owned(),
        private_key: [0x11; 32],
        control_peer: [0x22; 32],
        route: KernelRoute::FuseUser,
        overlay: "/workspace/.layerfs/overlay.sqlite".to_owned(),
        mounts: "/workspace/mnt".to_owned(),
        command_uid: uid,
        command_gid: gid,
        limits: DaemonLimits {
            connections: 8,
            handshake_ms: 5000,
            idle_ttl_ms: 30000,
            request_deadline_ms: 30000,
            cache_bytes: 64 * 1024 * 1024,
            namespaces: 4,
            pager_kib: 64,
            serial_low_water: 16,
        },
        store: DaemonStore::Cloudflare {
            worker_url: "https://layerfs-store.example.workers.dev".to_owned(),
            store_key: store_key.to_owned(),
            worker_token: "TOP_SECRET_WORKER_TOKEN".to_owned(),
            r2: R2DaemonConfig {
                endpoint: "https://acct.r2.cloudflarestorage.com".to_owned(),
                bucket: "layerfs-packs".to_owned(),
                prefix: "shop".to_owned(),
                region: "auto".to_owned(),
                access_key: "r2-akid".to_owned(),
                secret_key: "TOP_SECRET_R2_KEY".to_owned(),
            },
            cache_dir: "/workspace/.layerfs/cache/cloudflare".to_owned(),
            authority: StoreAuthority {
                binding: vec![0xab; 16],
                cursor_key: [0xcd; 32],
            },
        },
        idle_exit: None,
    };

    // Root uid=0 or gid=0 MUST be refused by DaemonSetup::check()
    assert!(base_setup(0, 0, "cf1").encode().is_err());
    assert!(base_setup(0, 1000, "cf1").encode().is_err());
    assert!(base_setup(1000, 0, "cf1").encode().is_err());

    // Non-root agent uid=1000, gid=1000 succeeds & roundtrips
    let agent = base_setup(1000, 1000, "cf1");
    assert_eq!(StoreKind::Cloudflare.as_str(), "cloudflare");
    assert!(agent.opens_existing());
    let encoded = agent.encode().unwrap();
    let decoded = DaemonSetup::decode(&encoded).unwrap();
    assert_eq!(decoded, agent);

    // Debug formatting redacts ALL secrets
    let dbg = format!("{decoded:?}");
    assert!(!dbg.contains("TOP_SECRET_WORKER_TOKEN"), "DaemonSetup Debug leaked worker_token!");
    assert!(!dbg.contains("TOP_SECRET_R2_KEY"), "DaemonSetup Debug leaked r2.secret_key!");
    assert!(dbg.contains("[redacted]"));

    // store_key with '/' is refused by DaemonStore::Cloudflare::check()
    assert!(base_setup(1000, 1000, "a/b").encode().is_err());
}
