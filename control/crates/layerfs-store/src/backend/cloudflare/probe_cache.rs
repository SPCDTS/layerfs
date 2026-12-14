//! Short-lived local Cloudflare probe cache keyed by Store identity,
//! backend binding, credentials, `login_revision`, catalog version, and TTL.
//!
//! Only hashed fingerprints of credentials and bindings are persisted (never
//! plaintext secrets). Stale entries, expired JWTs, changed bindings/catalog
//! versions, or probe/open failures invalidate the entry immediately.
use crate::admin::record::store::StoreRecord;
use layerfs_home::disk;
use layerfs_home::json;
use layerfs_persistence::{CloudflareHandles, CloudflareSelection};
use layerfs_protocol::sdk::{hex, SdkValue};
use layerfs_storage::port::PersistenceError;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

/// Environment variable overriding the Cloudflare probe cache TTL in
/// milliseconds. Set to `0` to disable probe cache reuse completely.
pub const PROBE_TTL_MS_ENV: &str = "LAYERFS_CLOUDFLARE_PROBE_TTL_MS";

/// Default short validity window for reusing a live probe within one recovery.
pub const DEFAULT_PROBE_TTL_MS: i64 = 5_000;

const CACHE_FILE_NAME: &str = "probe_cache.json";
const CACHE_SCHEMA_VERSION: i64 = 1;

/// Catalog identity metadata observed from a live Worker `/v1/open` reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeCatalogVersion {
    /// Hex-encoded 32-byte catalog ID.
    pub catalog_id: String,
    /// Monotonic catalog incarnation number.
    pub incarnation: i64,
    /// Store schema version.
    pub schema_version: i64,
    /// Normalized R2 key prefix returned by the Worker.
    pub r2_prefix: String,
}

/// Returns the active probe cache TTL in milliseconds (`0` disables reuse).
pub fn ttl_ms() -> i64 {
    match std::env::var(PROBE_TTL_MS_ENV) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                DEFAULT_PROBE_TTL_MS
            } else {
                match trimmed.parse::<i64>() {
                    Ok(ms) if ms > 0 => ms,
                    _ => 0,
                }
            }
        }
        Err(_) => DEFAULT_PROBE_TTL_MS,
    }
}

/// Returns the path of the store-scoped `probe_cache.json` file.
pub fn cache_path(cache_dir: &Path, store_key: &str) -> PathBuf {
    CloudflareHandles::store_cache_dir(cache_dir, store_key).join(CACHE_FILE_NAME)
}

/// Removes any cached probe entry for `(cache_dir, store_key)`.
pub fn invalidate(cache_dir: &Path, store_key: &str) {
    let path = cache_path(cache_dir, store_key);
    let _ = std::fs::remove_file(path);
}

/// Invalidates the probe cache when an open or history operation fails due to
/// auth, binding, unavailability, or protocol/integrity mismatch.
pub fn invalidate_on_persistence_error(
    cache_dir: &Path,
    store_key: &str,
    err: &PersistenceError,
) {
    match err {
        PersistenceError::Busy => {}
        PersistenceError::Refused { .. }
        | PersistenceError::BackendUnavailable
        | PersistenceError::Missing
        | PersistenceError::Malformed
        | PersistenceError::Uncertain => invalidate(cache_dir, store_key),
    }
}

/// Stores a freshly verified live probe result in `probe_cache.json` (`0600`).
pub fn store(
    record: &StoreRecord,
    selection: &CloudflareSelection,
    binding: &[u8],
    catalog: &ProbeCatalogVersion,
    server_version: &str,
    latency_ms: i64,
) {
    if ttl_ms() <= 0 {
        return;
    }
    let now_ms = disk::now_ms();
    if jwt_expired_at(&selection.worker_token, now_ms) {
        invalidate(&selection.cache_dir, &selection.store_key);
        return;
    }
    let fp = fingerprint(record, selection, binding);
    let entry = SdkValue::map([
        ("version", SdkValue::Int(CACHE_SCHEMA_VERSION)),
        ("fingerprint", SdkValue::text(fp)),
        ("catalog_id", SdkValue::text(&catalog.catalog_id)),
        ("incarnation", SdkValue::Int(catalog.incarnation)),
        ("schema_version", SdkValue::Int(catalog.schema_version)),
        ("r2_prefix", SdkValue::text(normalized_prefix(&catalog.r2_prefix))),
        ("server_version", SdkValue::text(server_version)),
        ("latency_ms", SdkValue::Int(latency_ms)),
        ("checked_at_ms", SdkValue::Int(now_ms)),
    ]);
    let path = cache_path(&selection.cache_dir, &selection.store_key);
    let _ = disk::write_record(&path, &entry);
}

/// Returns a cached reached row `{ at, server_version, latency_ms }` iff the
/// Store identity, binding, credentials, `login_revision`, catalog version,
/// R2 prefix, JWT expiry, and TTL all match; otherwise invalidates stale/expired
/// entries when appropriate and returns `None`.
pub fn lookup_valid(record: &StoreRecord, selection: &CloudflareSelection) -> Option<SdkValue> {
    let ttl = ttl_ms();
    if ttl <= 0 {
        return None;
    }
    let now_ms = disk::now_ms();
    if jwt_expired_at(&selection.worker_token, now_ms) {
        invalidate(&selection.cache_dir, &selection.store_key);
        return None;
    }
    let binding = record.binding()?;
    let path = cache_path(&selection.cache_dir, &selection.store_key);
    let text = std::fs::read_to_string(&path).ok()?;
    let Ok(val) = json::parse(text.trim()) else {
        invalidate(&selection.cache_dir, &selection.store_key);
        return None;
    };
    if val.get_int("version") != Some(CACHE_SCHEMA_VERSION) {
        invalidate(&selection.cache_dir, &selection.store_key);
        return None;
    }
    let expected_fp = fingerprint(record, selection, binding);
    if val.get_text("fingerprint") != Some(expected_fp.as_str()) {
        return None;
    }
    let checked_at_ms = val.get_int("checked_at_ms")?;
    if now_ms < checked_at_ms || now_ms.saturating_sub(checked_at_ms) >= ttl {
        invalidate(&selection.cache_dir, &selection.store_key);
        return None;
    }
    let catalog_id = val.get_text("catalog_id")?;
    let incarnation = val.get_int("incarnation")?;
    let schema_version = val.get_int("schema_version")?;
    let r2_prefix = val.get_text("r2_prefix")?;
    if schema_version != 1 || normalized_prefix(r2_prefix) != normalized_prefix(&selection.r2.prefix) {
        invalidate(&selection.cache_dir, &selection.store_key);
        return None;
    }
    if let Some((_seq, local_cid, local_inc, local_prefix)) =
        CloudflareHandles::cached_catalog_state(&selection.cache_dir, &selection.store_key)
    {
        if hex(&local_cid) != catalog_id
            || local_inc != incarnation
            || normalized_prefix(&local_prefix) != normalized_prefix(r2_prefix)
        {
            invalidate(&selection.cache_dir, &selection.store_key);
            return None;
        }
    }
    let server_version = val.get_text("server_version")?;
    let latency_ms = val.get_int("latency_ms").unwrap_or(0);
    Some(SdkValue::map([
        ("at", SdkValue::Int(checked_at_ms)),
        ("server_version", SdkValue::text(server_version)),
        ("latency_ms", SdkValue::Int(latency_ms)),
    ]))
}

/// Checks if a JWT bearer token's `exp` claim is at or before `now_ms`.
/// Non-JWT opaque bearer tokens return `false`.
pub fn jwt_expired_at(token: &str, now_ms: i64) -> bool {
    let mut parts = token.trim().split('.');
    let (Some(_hdr), Some(payload), Some(_sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let Some(bytes) = decode_base64url(payload) else {
        return false;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return false;
    };
    let Ok(val) = json::parse(text.trim()) else {
        return false;
    };
    let Some(exp_secs) = val.get_int("exp") else {
        return false;
    };
    exp_secs.saturating_mul(1000) <= now_ms
}

fn normalized_prefix(prefix: &str) -> &str {
    prefix.trim_matches('/')
}

fn hash_str(hasher: &mut Sha256, value: &str) {
    hash_bytes(hasher, value.as_bytes());
}

fn hash_bytes(hasher: &mut Sha256, value: &[u8]) {
    hasher.update((value.len() as u64).to_le_bytes());
    hasher.update(value);
}

fn fingerprint(record: &StoreRecord, selection: &CloudflareSelection, binding: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"layerfs-cf-probe-cache-v1\0");
    hash_str(&mut hasher, record.name());
    hash_str(&mut hasher, selection.worker_url.trim_end_matches('/'));
    hash_str(&mut hasher, &selection.store_key);
    hash_str(&mut hasher, &selection.r2.endpoint);
    hash_str(&mut hasher, &selection.r2.bucket);
    hash_str(&mut hasher, normalized_prefix(&selection.r2.prefix));
    hash_str(&mut hasher, &selection.r2.region);
    hash_str(&mut hasher, &selection.r2.access_key);
    hasher.update([
        u8::from(selection.r2.allow_endpoint_path),
        u8::from(selection.r2.allow_tls),
    ]);
    hash_bytes(&mut hasher, binding);
    hash_str(&mut hasher, record.login_revision().unwrap_or(""));
    hash_str(&mut hasher, &selection.worker_token);
    hash_str(&mut hasher, &selection.r2.secret_key);
    let digest: [u8; 32] = hasher.finalize().into();
    hex(&digest)
}

fn decode_base64url(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((input.len() * 3) / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;
    for &b in input.as_bytes() {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' | b'+' => 62,
            b'_' | b'/' => 63,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(val);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1u32 << bits) - 1;
        }
    }
    Some(out)
}
