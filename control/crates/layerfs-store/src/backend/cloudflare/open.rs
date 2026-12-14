//! Opening a Cloudflare Store for direct calls, one-shot reads, and cache
//! directory resolution.
use super::address::ParsedAddress;
use super::{login, probe_cache};
use crate::admin::record::identity::Identity;
use crate::admin::record::store::{StoreRecord, StoreRef};
use crate::data::project::record::discovery;
use layerfs_home::disk;
use layerfs_home::reply::outcome::{refused, with_fix};
use layerfs_persistence::{CloudflareHandles, CloudflareR2Config, CloudflareSelection};
use layerfs_protocol::sdk::{SdkRefusal, SdkValue};
use layerfs_store_service::{OpenRefusal, StoreService};
use std::path::{Path, PathBuf};
use std::time::Duration;

type Result<T> = std::result::Result<T, SdkRefusal>;

/// Environment variable overriding the Cloudflare Store local catalog/pack cache root.
pub const CACHE_DIR_ENV: &str = "LAYERFS_CLOUDFLARE_CACHE_DIR";

/// Resolves the Cloudflare Store local cache directory:
/// `LAYERFS_CLOUDFLARE_CACHE_DIR` if non-empty, else `<home>/cache/cloudflare`.
/// Ensures the directory exists with mode `0700`.
pub fn cache_dir(home: Option<&Path>) -> Result<PathBuf> {
    let dir = match std::env::var_os(CACHE_DIR_ENV).filter(|v| !v.is_empty()) {
        Some(path) => PathBuf::from(path),
        None => {
            let root = match home {
                Some(h) => h.to_path_buf(),
                None => discovery::home_of(None)?,
            };
            root.join("cache").join("cloudflare")
        }
    };
    disk::private_dir(&dir)?;
    Ok(dir)
}

/// Builds a [`CloudflareSelection`] from parsed URL parts and credentials.
pub fn selection_from_parts(
    parsed: &ParsedAddress,
    access_key: &str,
    worker_token: &str,
    r2_secret_key: &str,
    cache_root: PathBuf,
    timeout: Duration,
) -> CloudflareSelection {
    let mut selection = CloudflareSelection::new(
        parsed.worker_url.clone(),
        parsed.store_key.clone(),
        worker_token.to_owned(),
        CloudflareR2Config {
            endpoint: parsed.r2_endpoint.clone(),
            bucket: parsed.r2_bucket.clone(),
            prefix: parsed.r2_prefix.clone(),
            region: parsed.r2_region.clone(),
            access_key: access_key.to_owned(),
            secret_key: r2_secret_key.to_owned(),
            allow_tls: true,
            allow_endpoint_path: true,
        },
        cache_root,
    );
    selection.connect_timeout = timeout;
    selection.io_timeout = timeout;
    selection
}

/// Builds a [`CloudflareSelection`] from a saved [`StoreRecord`].
pub fn selection(home: &Path, record: &StoreRecord) -> Result<CloudflareSelection> {
    let StoreRef::Cloudflare {
        worker_url,
        store_key,
        r2_endpoint,
        r2_bucket,
        r2_prefix,
        r2_region,
        ..
    } = record.store_ref()?
    else {
        return Err(refused(
            "InvalidInput",
            format!("Store {} is not a Cloudflare Store", record.name()),
        ));
    };
    let (access_key, saved) = login::read_for(record)?;
    let dir = cache_dir(Some(home))?;
    Ok(CloudflareSelection::new(
        worker_url.clone(),
        store_key.clone(),
        saved.worker_token().to_owned(),
        CloudflareR2Config {
            endpoint: r2_endpoint.clone(),
            bucket: r2_bucket.clone(),
            prefix: r2_prefix.clone(),
            region: r2_region.clone(),
            access_key,
            secret_key: saved.r2_secret_key().to_owned(),
            allow_tls: true,
            allow_endpoint_path: true,
        },
        dir,
    ))
}

fn finish_open(
    sel: &CloudflareSelection,
    record: Option<&StoreRecord>,
    opened: std::result::Result<StoreService, OpenRefusal>,
) -> Result<StoreService> {
    opened.map_err(|refusal| {
        if !matches!(refusal, OpenRefusal::Busy(_)) {
            probe_cache::invalidate(&sel.cache_dir, &sel.store_key);
        }
        match record {
            Some(rec) => map_open_refusal(rec, refusal),
            None => map_open_refusal_plain(refusal),
        }
    })
}

/// Opens a writable [`StoreService`] on the Cloudflare Store named by `record`.
pub fn open_cloudflare(
    home: &Path,
    record: &StoreRecord,
    identity: &Identity,
    template: &Path,
) -> Result<StoreService> {
    let sel = selection(home, record)?;
    let opened =
        StoreService::open_cloudflare(&sel, &identity.binding, identity.cursor_key, template);
    finish_open(&sel, Some(record), opened)
}

/// Opens a writable [`StoreService`] using `args.cloudflare` (or `args.home`/`args.store`).
pub fn open_cloudflare_args(
    args: &crate::admin::open::args::OpenArgs,
    identity: &Identity,
    template: &Path,
) -> Result<StoreService> {
    if let Some(sel) = args.cloudflare.as_ref() {
        disk::private_dir(&sel.cache_dir)?;
        let record = args.store_record.as_ref().map(|v| {
            let name = args.store.as_deref().unwrap_or("");
            StoreRecord::from_record(name, v.clone())
        });
        let opened =
            StoreService::open_cloudflare(sel, &identity.binding, identity.cursor_key, template);
        return finish_open(sel, record.as_ref(), opened);
    }
    let home = discovery::home_of(args.home.as_deref())?;
    let store = args
        .store
        .as_deref()
        .ok_or_else(|| refused("NoSuchStore", "the call names no Store"))?;
    let record = StoreRecord::of(&home, store)?;
    open_cloudflare(&home, &record, identity, template)
}

/// Opens a metadata-only writable [`StoreService`] (no mount lease, no R2 pack prefetch)
/// using `args.cloudflare` or `args.home`/`args.store`.
pub fn open_cloudflare_metadata_write_args(
    args: &crate::admin::open::args::OpenArgs,
    identity: &Identity,
) -> Result<StoreService> {
    if let Some(sel) = args.cloudflare.as_ref() {
        disk::private_dir(&sel.cache_dir)?;
        let record = args.store_record.as_ref().map(|v| {
            let name = args.store.as_deref().unwrap_or("");
            StoreRecord::from_record(name, v.clone())
        });
        let opened = StoreService::open_cloudflare_metadata_write(
            sel,
            &identity.binding,
            identity.cursor_key,
        );
        return finish_open(sel, record.as_ref(), opened);
    }
    let home = discovery::home_of(args.home.as_deref())?;
    let store = args
        .store
        .as_deref()
        .ok_or_else(|| refused("NoSuchStore", "the call names no Store"))?;
    let record = StoreRecord::of(&home, store)?;
    let sel = selection(&home, &record)?;
    let opened = StoreService::open_cloudflare_metadata_write(
        &sel,
        &identity.binding,
        identity.cursor_key,
    );
    finish_open(&sel, Some(&record), opened)
}

/// Opens a one-shot read-only [`StoreService`] on the Cloudflare Store named by `record`.
pub fn open_cloudflare_read_only(
    home: &Path,
    record: &StoreRecord,
    identity: &Identity,
) -> Result<StoreService> {
    let sel = selection(home, record)?;
    let opened = StoreService::open_cloudflare_read_only(&sel, &identity.binding, identity.cursor_key);
    finish_open(&sel, Some(record), opened)
}

/// Opens a one-shot read-only [`StoreService`] using `args`.
pub fn open_cloudflare_read_args(
    args: &crate::admin::open::args::OpenArgs,
    identity: &Identity,
) -> Result<StoreService> {
    if let Some(sel) = args.cloudflare.as_ref() {
        disk::private_dir(&sel.cache_dir)?;
        let record = args.store_record.as_ref().map(|v| {
            let name = args.store.as_deref().unwrap_or("");
            StoreRecord::from_record(name, v.clone())
        });
        let opened =
            StoreService::open_cloudflare_read_only(sel, &identity.binding, identity.cursor_key);
        return finish_open(sel, record.as_ref(), opened);
    }
    let home = discovery::home_of(args.home.as_deref())?;
    let store = args
        .store
        .as_deref()
        .ok_or_else(|| refused("NoSuchStore", "the call names no Store"))?;
    let record = StoreRecord::of(&home, store)?;
    open_cloudflare_read_only(&home, &record, identity)
}

/// Opens a one-shot read-only [`StoreService`] reusing an already-fetched
/// `POST /v1/open` JSON body from a preceding probe.
pub fn open_cloudflare_read_from_open_json(
    args: &crate::admin::open::args::OpenArgs,
    identity: &Identity,
    open_reply_json: &str,
) -> Result<StoreService> {
    let sel = if let Some(sel) = args.cloudflare.as_ref() {
        disk::private_dir(&sel.cache_dir)?;
        sel.clone()
    } else {
        let home = discovery::home_of(args.home.as_deref())?;
        let store = args
            .store
            .as_deref()
            .ok_or_else(|| refused("NoSuchStore", "the call names no Store"))?;
        let record = StoreRecord::of(&home, store)?;
        selection(&home, &record)?
    };
    let record = args.store_record.as_ref().map(|v| {
        let name = args.store.as_deref().unwrap_or("");
        StoreRecord::from_record(name, v.clone())
    });
    let opened = StoreService::open_cloudflare_read_only_from_open_json(
        &sel,
        &identity.binding,
        identity.cursor_key,
        open_reply_json,
    );
    finish_open(&sel, record.as_ref(), opened)
}

/// Whether `message` describes a transport/connection failure before a Cloudflare
/// Store HTTP service answered (so a loopback reachability hint applies).
pub fn not_connected(message: &str) -> bool {
    !message.contains("returned HTTP") && !message.contains("R2 refused check")
}

/// Encodes `selection` for a worker `store.reach` request.
pub(crate) fn encode_selection(selection: &CloudflareSelection) -> SdkValue {
    SdkValue::map([
        ("worker_url", SdkValue::text(&selection.worker_url)),
        ("store_key", SdkValue::text(&selection.store_key)),
        ("worker_token", SdkValue::text(&selection.worker_token)),
        ("r2_endpoint", SdkValue::text(&selection.r2.endpoint)),
        ("r2_bucket", SdkValue::text(&selection.r2.bucket)),
        ("r2_prefix", SdkValue::text(&selection.r2.prefix)),
        ("r2_region", SdkValue::text(&selection.r2.region)),
        ("r2_access_key", SdkValue::text(&selection.r2.access_key)),
        ("r2_secret_key", SdkValue::text(&selection.r2.secret_key)),
        (
            "connect_timeout_ms",
            SdkValue::Int(
                i64::try_from(selection.connect_timeout.as_millis()).unwrap_or(i64::MAX),
            ),
        ),
        (
            "io_timeout_ms",
            SdkValue::Int(i64::try_from(selection.io_timeout.as_millis()).unwrap_or(i64::MAX)),
        ),
    ])
}

/// Decodes a `CloudflareSelection` carried by a worker `store.reach` request.
pub(crate) fn decode_selection(value: &SdkValue) -> Result<CloudflareSelection> {
    let field = |key: &str| {
        value
            .get_text(key)
            .map(str::to_owned)
            .ok_or_else(|| refused("InvalidInput", format!("store.reach missing cloudflare.{key}")))
    };
    let mut selection = CloudflareSelection::new(
        field("worker_url")?,
        field("store_key")?,
        field("worker_token")?,
        CloudflareR2Config {
            endpoint: field("r2_endpoint")?,
            bucket: field("r2_bucket")?,
            prefix: value.get_text("r2_prefix").unwrap_or("").to_owned(),
            region: value.get_text("r2_region").unwrap_or("auto").to_owned(),
            access_key: field("r2_access_key")?,
            secret_key: field("r2_secret_key")?,
            allow_tls: true,
            allow_endpoint_path: true,
        },
        std::env::temp_dir(),
    );
    if let Some(ms) = value.get_int("connect_timeout_ms") {
        selection.connect_timeout = Duration::from_millis(ms.max(1) as u64);
    }
    if let Some(ms) = value.get_int("io_timeout_ms") {
        selection.io_timeout = Duration::from_millis(ms.max(1) as u64);
    }
    Ok(selection)
}

/// Discovers the Store's `binding_key` from the DO (`POST /v1/open { discover: true }`).
pub fn read_binding(selection: &CloudflareSelection) -> Result<Vec<u8>> {
    CloudflareHandles::binding(selection).map_err(|err| {
        refused(
            "Failed",
            format!(
                "the Cloudflare Store binding could not be read: {}",
                crate::words::persistence(&err)
            ),
        )
    })
}

fn map_open_refusal(record: &StoreRecord, refusal: OpenRefusal) -> SdkRefusal {
    match refusal {
        OpenRefusal::Unsupported(reason) => refused("Unsupported", reason.0),
        OpenRefusal::Missing(reason) => refused("NoStore", reason),
        OpenRefusal::Busy(reason) => refused("Busy", reason),
        OpenRefusal::Outdated(status) => {
            refused(crate::admin::status::state::OLD_STORE, status)
        }
        OpenRefusal::Failed(reason) => {
            if reason.contains("401") || reason.contains("unauthorized") {
                with_fix(
                    refused("Denied", reason),
                    login::password_fix(record),
                )
            } else if reason.contains("unavailable") {
                refused("Unavailable", reason)
            } else {
                refused("Failed", reason)
            }
        }
    }
}

fn map_open_refusal_plain(refusal: OpenRefusal) -> SdkRefusal {
    match refusal {
        OpenRefusal::Unsupported(reason) => refused("Unsupported", reason.0),
        OpenRefusal::Missing(reason) => refused("NoStore", reason),
        OpenRefusal::Busy(reason) => refused("Busy", reason),
        OpenRefusal::Outdated(status) => refused(crate::admin::status::state::OLD_STORE, status),
        OpenRefusal::Failed(reason) => {
            if reason.contains("401") || reason.contains("unauthorized") {
                refused("Denied", reason)
            } else if reason.contains("unavailable") {
                refused("Unavailable", reason)
            } else {
                refused("Failed", reason)
            }
        }
    }
}
