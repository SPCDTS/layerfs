use layerfs_persistence::internals::cloudflare::{
    do_client_open_once, do_client_stream_snapshot, TestPackCache,
};
use layerfs_storage::port::PersistenceError;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

struct TempDir(std::path::PathBuf);
impl TempDir {
    fn new(label: &str) -> Self {
        static N: AtomicUsize = AtomicUsize::new(1);
        let p = std::env::temp_dir().join(format!(
            "layerfs-cf-test-{}-{}-{label}",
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

#[test]
fn do_client_reuses_keep_alive_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);

    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        accepts_srv.fetch_add(1, Ordering::SeqCst);
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        for _ in 0..5 {
            let mut len = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap() == 0 {
                    return;
                }
                if line == "\r\n" {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    if k.eq_ignore_ascii_case("content-length") {
                        len = v.trim().parse().unwrap_or(0);
                    }
                }
            }
            let mut body = vec![0u8; len];
            reader.read_exact(&mut body).unwrap();
            let resp_body = r#"{"ok":true,"head_seq":1,"incarnation":1}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                resp_body.len(),
                resp_body
            );
            stream.write_all(resp.as_bytes()).unwrap();
            stream.flush().unwrap();
        }
    });

    let url = format!("http://{addr}");
    let (rts, res) = do_client_open_once(&url, "store-1", "tok-1", 5);
    assert!(res.is_ok(), "unexpected err: {res:?}");
    assert_eq!(rts, 5);
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    handle.join().unwrap();
}

#[test]
fn do_client_one_attempt_rule_never_retries_dropped_reply() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);

    let handle = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        accepts_srv.fetch_add(1, Ordering::SeqCst);
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                break;
            }
        }
        // Drop socket immediately without sending any response!
        drop(reader);
    });

    let url = format!("http://{addr}");
    let (rts, res) = do_client_open_once(&url, "store-1", "tok-1", 1);
    assert_eq!(res, Err(PersistenceError::Uncertain));
    assert_eq!(rts, 1);
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    handle.join().unwrap();
}

#[test]
fn do_client_streams_chunked_snapshot_ndjson() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().unwrap();

    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        loop {
            line.clear();
            if reader.read_line(&mut line).unwrap() == 0 || line == "\r\n" {
                break;
            }
        }
        let chunk1 = "{\"type\":\"header\",\"snapshot_seq\":3,\"schema_version\":1}\n";
        let chunk2 = "{\"type\":\"footer\",\"snapshot_seq\":3}\n";
        let payload = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/x-ndjson\r\n\r\n{:x}\r\n{}\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            chunk1.len(),
            chunk1,
            chunk2.len(),
            chunk2,
        );
        stream.write_all(payload.as_bytes()).unwrap();
        stream.flush().unwrap();
    });

    let url = format!("http://{addr}");
    let lines = do_client_stream_snapshot(&url, "store-1", "tok-1").expect("stream snapshot");
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains("\"header\""));
    assert!(lines[1].contains("\"footer\""));
    handle.join().unwrap();
}

#[test]
fn pack_cache_writes_reads_evicts_and_handles_enoent() {
    let dir = TempDir::new("cache");
    let store_dir = dir.path().join("store");
    let packs_dir = store_dir.join("packs").join("aa");
    std::fs::create_dir_all(&packs_dir).unwrap();
    // Stale .part.* file should be removed on cache open.
    let stale = packs_dir
        .join("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.part.1.2.3");
    std::fs::write(&stale, b"stale").unwrap();

    // Budget 24 KiB: each pack is 8 KiB.
    let cache = TestPackCache::open(&store_dir, 24 * 1024).unwrap();
    assert!(!stale.exists());

    let d1 = [0x11u8; 32];
    let d2 = [0x22u8; 32];
    let d3 = [0x33u8; 32];
    let b1 = vec![1u8; 8 * 1024];
    let b2 = vec![2u8; 8 * 1024];
    let b3 = vec![3u8; 8 * 1024];

    cache.pin(&[d1]);
    cache.put(&d1, &b1);
    cache.put(&d2, &b2);
    assert!(cache.has(&d1));
    assert!(cache.has(&d2));

    // Reading range works cleanly.
    assert_eq!(
        cache.get_range(&d1, b1.len(), 100, 64).unwrap().as_deref(),
        Some(&b1[100..164])
    );

    // Putting d3 pushes over 90% of 24 KiB; LRU eviction skips pinned d1 and evicts d2!
    cache.put(&d3, &b3);
    assert!(cache.has(&d1), "pinned pack must survive eviction");
    assert!(cache.has(&d3));
    assert!(!cache.has(&d2), "unpinned oldest pack should be evicted");

    // External unlink (ENOENT race) returns Ok(None) cleanly instead of failing.
    let mut d3_hex = String::with_capacity(d3.len() * 2);
    for b in d3 {
        use std::fmt::Write;
        let _ = write!(d3_hex, "{b:02x}");
    }
    let d3_path = store_dir
        .join("packs")
        .join(&d3_hex[0..2])
        .join(format!("{d3_hex}.pack"));
    std::fs::remove_file(&d3_path).unwrap();
    assert_eq!(cache.get_whole(&d3, b3.len()).unwrap(), None);
    assert!(!cache.has(&d3));
    cache.unpin_all();
    assert!(cache.cached_bytes() <= 24 * 1024);
}

#[test]
fn do_client_rejects_crlf_and_maps_429_unavailable() {
    let (_, bad1) = do_client_open_once("http://127.0.0.1:9", "bad\r\nX-Injected: 1", "tok", 1);
    assert!(matches!(bad1, Err(PersistenceError::Refused { .. })));

    let (_, bad2) = do_client_open_once("http://127.0.0.1:9", "store", "tok\nEvil: 1", 1);
    assert!(matches!(bad2, Err(PersistenceError::Refused { .. })));

    let (_, bad3) = do_client_open_once("http://127.0.0.1:9", "store\x00", "tok", 1);
    assert!(matches!(bad3, Err(PersistenceError::Refused { .. })));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = [0u8; 1024];
        let _ = sock.read(&mut buf);
        let body = r#"{"error":{"code":"rate_limited","message":"too many requests"}}"#;
        let reply = format!(
            "HTTP/1.1 429 Too Many Requests\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        sock.write_all(reply.as_bytes()).unwrap();
    });

    let (_, res) = do_client_open_once(&format!("http://{addr}"), "store-429", "tok-429", 1);
    assert_eq!(res.unwrap_err(), PersistenceError::BackendUnavailable);
    srv.join().unwrap();
}
