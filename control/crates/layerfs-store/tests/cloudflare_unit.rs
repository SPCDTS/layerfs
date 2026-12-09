//! Unit checks for Cloudflare Store URL hygiene, credential parsing/redaction,
//! and cache directory resolution.
use layerfs_home::names::StoreName;
use layerfs_protocol::sdk::SdkValue;
use layerfs_store::backend::cloudflare::connect::{connect_or_update, StoreConnect};
use layerfs_store::backend::cloudflare::{address, login, open};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

fn temp_root(tag: &str) -> PathBuf {
    let base = std::env::var_os("LAYERFS_TEST_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join(format!(
        "lfs-cf-unit-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn url_hygiene_rejects_credentials_and_fragments_and_renders_hidden() {
    let clean_https = "cloudflare+https://my-layerfs.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=layerfs-packs&prefix=shop";
    let clean_http = "cloudflare+http://127.0.0.1:8787?r2=http://127.0.0.1:8787/cdn-cgi/local/r2/s3&bucket=layerfs-packs";
    assert!(address::is_cloudflare_url(clean_https));
    assert!(address::is_cloudflare_url(clean_http));
    assert!(!address::holds_login(clean_https));
    assert!(!address::holds_login(clean_http));
    assert_eq!(address::shown(clean_https), clean_https);
    assert!(address::refuse_login(clean_https).is_ok());
    assert!(address::refuse_login(clean_http).is_ok());

    let parsed = address::parse(clean_https, "shop").unwrap();
    assert_eq!(parsed.worker_url, "https://my-layerfs.workers.dev");
    assert_eq!(parsed.store_key, "shop");
    assert_eq!(parsed.r2_endpoint, "https://acct.r2.cloudflarestorage.com");
    assert_eq!(parsed.r2_bucket, "layerfs-packs");
    assert_eq!(parsed.r2_prefix, "shop");
    assert_eq!(parsed.r2_region, "auto");

    let parsed_local = address::parse(
        "cloudflare+http://127.0.0.1:8787/stores/custom-key?r2=http://127.0.0.1:8787/cdn-cgi/local/r2/s3&bucket=layerfs-packs",
        "ignored",
    )
    .unwrap();
    assert_eq!(parsed_local.worker_url, "http://127.0.0.1:8787");
    assert_eq!(parsed_local.store_key, "custom-key");

    let dirty = [
        "cloudflare+https://user@my-layerfs.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=b",
        "cloudflare+https://my-layerfs.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=b#frag",
        "cloudflare+https://my-layerfs.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=b&token=abc",
        "cloudflare+https://my-layerfs.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=b&auth=abc",
        "cloudflare+https://my-layerfs.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=b&secret=abc",
        "cloudflare+https://my-layerfs.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=b&password=abc",
        "cloudflare+https://my-layerfs.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=b&access_key=abc",
        "cloudflare+https://my-layerfs.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=b&secret_key=abc",
        "cloudflare+https://my-layerfs.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=b&session_token=abc",
        "cloudflare+https://my-layerfs.workers.dev?r2=https://u:p@acct.r2.cloudflarestorage.com&bucket=b",
    ];
    for url in dirty {
        assert!(address::holds_login(url), "expected holds_login on {url}");
        assert_eq!(address::shown(url), address::HIDDEN);
        assert_eq!(address::refuse_login(url).unwrap_err().code, "InvalidInput");
    }
}

#[test]
fn password_stdin_parses_json_and_two_lines_and_redacts_debug() {
    let (wt, sk) =
        login::parse_password_stdin(r#"{"worker_token":"tok-1","r2_secret_key":"sec-2"}"#)
            .unwrap();
    assert_eq!(wt, "tok-1");
    assert_eq!(sk, "sec-2");

    let (wt2, sk2) = login::parse_password_stdin("  tok-line-1  \r\n  sec-line-2  \n").unwrap();
    assert_eq!(wt2, "tok-line-1");
    assert_eq!(sk2, "sec-line-2");

    assert_eq!(
        login::parse_password_stdin("only-one-line").unwrap_err().code,
        "InvalidInput"
    );
    assert_eq!(
        login::parse_password_stdin(r#"{"worker_token":"only"}"#)
            .unwrap_err()
            .code,
        "InvalidInput"
    );

    let home = temp_root("secret");
    login::save(&home, "cfstore", "super-secret-worker", "super-secret-r2").unwrap();
    let saved = login::read(&home, "cfstore").unwrap().unwrap();
    assert_eq!(saved.worker_token(), "super-secret-worker");
    assert_eq!(saved.r2_secret_key(), "super-secret-r2");
    let dbg = format!("{saved:?}");
    assert!(!dbg.contains("super-secret-worker"));
    assert!(!dbg.contains("super-secret-r2"));
    assert!(dbg.contains("<redacted>"));

    let secret_file = home.join("secret/login/cfstore.json");
    let mode = std::fs::metadata(&secret_file).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    std::fs::remove_dir_all(&home).unwrap();
}

#[test]
fn cache_dir_defaults_under_home_with_0700() {
    let home = temp_root("cache");
    let dir = open::cache_dir(Some(&home)).unwrap();
    assert_eq!(dir, home.join("cache/cloudflare"));
    let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o700);
    std::fs::remove_dir_all(&home).unwrap();
}

fn read_http_head(stream: &mut std::net::TcpStream) -> String {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

#[test]
fn dry_run_probe_resolves_hostname_endpoint() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        for _ in 0..3 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let req = read_http_head(&mut stream);
            let first_line = req.lines().next().unwrap_or("");
            let (status, content_type, body) = if first_line.contains("/v1/health") {
                (
                    "200 OK",
                    "application/json",
                    r#"{"ok":true,"server_version":"cloudflare/test"}"#,
                )
            } else if first_line.contains("/cdn-cgi/local/r2/s3") {
                (
                    "200 OK",
                    "application/xml",
                    r#"<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>layerfs-packs</Name><KeyCount>0</KeyCount><MaxKeys>1</MaxKeys><IsTruncated>false</IsTruncated></ListBucketResult>"#,
                )
            } else if first_line.contains("/v1/open") {
                ("404 Not Found", "application/json", r#"{"uninitialized":true}"#)
            } else {
                break;
            };
            let reply = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(reply.as_bytes());
        }
    });

    let home = temp_root("hostname-probe").join("home");
    layerfs_home::disk::layout::create(&home).unwrap();
    let url = format!(
        "cloudflare+http://localhost:{port}?r2=http://localhost:{port}/cdn-cgi/local/r2/s3&bucket=layerfs-packs"
    );
    let out = connect_or_update(
        &home,
        &StoreConnect {
            store: StoreName::parse("cfhost").unwrap(),
            url,
            user: Some("test-access-key".to_owned()),
            password: Some(r#"{"worker_token":"wt","r2_secret_key":"sk"}"#.to_owned()),
            synchronous_commit: None,
            dry_run: true,
        },
    )
    .unwrap();

    assert_eq!(out.get("ok"), Some(&SdkValue::Bool(true)), "{out:?}");
    assert_eq!(out.get_text("outcome"), Some("tested"), "{out:?}");
    let here = out.get("here").unwrap();
    assert_eq!(here.get("ok"), Some(&SdkValue::Bool(true)), "{here:?}");
    assert_eq!(here.get("empty"), Some(&SdkValue::Bool(true)), "{here:?}");
    assert_eq!(
        here.get_text("server_version"),
        Some("cloudflare/test"),
        "{here:?}"
    );

    drop(server);
    std::fs::remove_dir_all(home.parent().unwrap()).unwrap();
}
