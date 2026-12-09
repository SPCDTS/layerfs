//! API-level checks for Cloudflare Stores: URL credential refusal,
//! `--synchronous_commit` refusal, `store.get` field projection, and `store.disconnect`.
use layerfs_api::home::{self, paths, write_record};
use layerfs_protocol::sdk::SdkValue;
use std::path::{Path, PathBuf};

fn tempdir() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "layerfs-store-cf-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn call(home: &Path, name: &str, args: &[(&str, SdkValue)]) -> Result<SdkValue, (String, String)> {
    let args = SdkValue::Map(
        args.iter()
            .map(|(n, v)| ((*n).to_owned(), v.clone()))
            .collect(),
    );
    layerfs_api::call(Some(crate::root::root_of(home)), name, args, &mut |_| {})
        .map_err(|r| (r.code, r.message))
}

#[test]
fn cloudflare_connect_refuses_url_secrets_and_synchronous_commit() {
    let home = tempdir();
    home::open(&home).unwrap();

    let (code, msg) = call(
        &home,
        "store.connect",
        &[
            ("store", SdkValue::text("cf1")),
            (
                "url",
                SdkValue::text(
                    "cloudflare+https://my.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=b&token=leak",
                ),
            ),
            ("user", SdkValue::text("akid")),
            ("password", SdkValue::text("wt\nsk")),
        ],
    )
    .unwrap_err();
    assert_eq!(code, "InvalidInput", "{msg}");

    let (code, msg) = call(
        &home,
        "store.connect",
        &[
            ("store", SdkValue::text("cf1")),
            (
                "url",
                SdkValue::text(
                    "cloudflare+https://my.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=b",
                ),
            ),
            ("user", SdkValue::text("akid")),
            ("password", SdkValue::text("wt\nsk")),
            ("synchronous_commit", SdkValue::text("local")),
        ],
    )
    .unwrap_err();
    assert_eq!(code, "InvalidInput", "{msg}");
    assert!(msg.contains("synchronous_commit"), "{msg}");

    std::fs::remove_dir_all(&home).unwrap();
}

#[test]
fn cloudflare_store_get_and_disconnect_follow_contract() {
    let home = tempdir();
    home::open(&home).unwrap();
    let url = "cloudflare+https://my.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=layerfs-packs&prefix=shop";
    write_record(
        &paths::store_record(&home, "cfshop"),
        &SdkValue::map([
            ("name", SdkValue::text("cfshop")),
            ("kind", SdkValue::text("cloudflare")),
            ("url", SdkValue::text(url)),
            ("user", SdkValue::text("r2-access-key")),
            ("worker_url", SdkValue::text("https://my.workers.dev")),
            ("store_key", SdkValue::text("cfshop")),
            ("r2_endpoint", SdkValue::text("https://acct.r2.cloudflarestorage.com")),
            ("r2_bucket", SdkValue::text("layerfs-packs")),
            ("r2_prefix", SdkValue::text("shop")),
            ("r2_region", SdkValue::text("auto")),
            ("binding", SdkValue::Bytes(vec![0xab; 16])),
            ("cursor", SdkValue::Bytes(vec![0xcd; 32])),
        ]),
    )
    .unwrap();

    let got = call(
        &home,
        "store.get",
        &[
            ("store", SdkValue::text("cfshop")),
            ("detail", SdkValue::Bool(true)),
        ],
    )
    .unwrap();
    assert_eq!(got.get_text("engine"), Some("cloudflare"), "{got:?}");
    assert_eq!(got.get_text("url"), Some(url), "{got:?}");
    assert_eq!(got.get_text("user"), Some("r2-access-key"), "{got:?}");
    assert_eq!(got.get("password_saved"), Some(&SdkValue::Bool(false)));
    assert_eq!(got.get("machine"), Some(&SdkValue::Null));
    assert_eq!(got.get("profile"), Some(&SdkValue::Null));
    assert_eq!(got.get("synchronous_commit"), Some(&SdkValue::Null));
    assert_eq!(got.get("sqlite_version"), Some(&SdkValue::Null));
    assert_eq!(got.get_text("binding"), Some("abababababababab"));

    // Corrupt/legacy record containing a secret query param renders HIDDEN.
    write_record(
        &paths::store_record(&home, "cfhidden"),
        &SdkValue::map([
            ("name", SdkValue::text("cfhidden")),
            ("kind", SdkValue::text("cloudflare")),
            ("url", SdkValue::text("cloudflare+https://my.workers.dev?r2=https://acct.r2.cloudflarestorage.com&bucket=b&secret=oops")),
            ("user", SdkValue::text("r2-access-key")),
            ("binding", SdkValue::Bytes(vec![0x11; 16])),
            ("cursor", SdkValue::Bytes(vec![0x22; 32])),
        ]),
    )
    .unwrap();
    let hidden = call(&home, "store.get", &[("store", SdkValue::text("cfhidden"))]).unwrap();
    assert_eq!(
        hidden.get_text("url"),
        Some("cloudflare://<hidden: not an address alone>")
    );

    let disc = call(
        &home,
        "store.disconnect",
        &[("store", SdkValue::text("cfshop")), ("detail", SdkValue::Bool(true))],
    )
    .unwrap();
    assert_eq!(disc.get("ok"), Some(&SdkValue::Bool(true)));
    assert_eq!(disc.get_text("outcome"), Some("disconnected"));
    assert!(!paths::store_record(&home, "cfshop").exists());

    std::fs::remove_dir_all(&home).unwrap();
}
