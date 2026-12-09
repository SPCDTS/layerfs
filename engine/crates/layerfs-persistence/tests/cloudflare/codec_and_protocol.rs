use layerfs_persistence::internals::cloudflare::{b64_roundtrip, json_roundtrip};
use layerfs_persistence::{CloudflareR2Config, CloudflareSelection};
use std::path::PathBuf;

#[test]
fn json_and_base64_round_trip() {
    let raw = r#"{"ok":true,"arr":[1,-42,"hello\n\"world\"",null,false]}"#;
    let reparsed = json_roundtrip(raw).expect("valid JSON");
    assert!(reparsed.contains("\"ok\":true"));
    assert!(reparsed.contains("-42"));
    assert!(reparsed.contains("hello\\n\\\"world\\\""));

    for len in [0usize, 1, 2, 3, 4, 5, 17, 64, 256] {
        let bytes: Vec<u8> = (0..len).map(|i| (i * 37) as u8).collect();
        let decoded = b64_roundtrip(&bytes).expect("b64 decode");
        assert_eq!(decoded, bytes, "failed at len={len}");
    }
}

#[test]
fn selection_redacts_secrets() {
    let sel = CloudflareSelection::new(
        "https://worker.example.dev",
        "store-alpha",
        "super-secret-worker-token",
        CloudflareR2Config {
            endpoint: "https://r2.example.dev".to_owned(),
            bucket: "layerfs-packs".to_owned(),
            prefix: "tenant-1".to_owned(),
            region: "auto".to_owned(),
            access_key: "ak-public".to_owned(),
            secret_key: "super-secret-r2-key".to_owned(),
            allow_tls: true,
            allow_endpoint_path: true,
        },
        PathBuf::from("/tmp/layerfs-cache"),
    );
    let dbg = format!("{sel:?}");
    assert!(!dbg.contains("super-secret-worker-token"));
    assert!(!dbg.contains("super-secret-r2-key"));
    assert!(dbg.contains("<redacted>"));
}
