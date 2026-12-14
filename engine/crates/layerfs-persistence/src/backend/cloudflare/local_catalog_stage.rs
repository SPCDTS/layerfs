//! Staging rehydration helpers, open metadata types, and advisory file locks
//! for `LocalCatalog`.
use super::super::catalog_apply::{apply_ndjson_line, apply_store_totals};
use super::super::client::{parse_change_entries, ChangeEntry, DoClient, DoError, SnapshotItem};
use super::super::codec::{hex_decode, JsonValue};
use super::super::schema::{
    ensure_indexes_and_triggers, ensure_tables_only, open_staging_connection,
    verify_staging_foreign_keys, SCHEMA_VERSION,
};
use super::super::snapshot_bin::{
    apply_bin_snapshot_stream, apply_store_totals_row, compute_snapshot_binding_digest,
};
use crate::backend::error::BackendError;
use crate::backend::sqlite::session::rows;
use rusqlite::{params, Connection, Transaction, TransactionBehavior};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct CatalogOpenStats {
    pub(crate) probe_ns: u64,
    pub(crate) schema_ns: u64,
    pub(crate) snapshot_http_ns: u64,
    pub(crate) snapshot_parse_ns: u64,
    pub(crate) snapshot_apply_ns: u64,
    pub(crate) snapshot_finish_ns: u64,
    pub(crate) sync_rpc_ns: u64,
    pub(crate) sync_apply_ns: u64,
    pub(crate) total_ns: u64,
    pub(crate) snapshot_bytes: u64,
    pub(crate) snapshot_rows: u64,
    pub(crate) sync_entries: u64,
    pub(crate) used_snapshot: bool,
    pub(crate) warm_hit: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct InlineSync {
    pub(crate) reset_required: bool,
    pub(crate) entries: Vec<ChangeEntry>,
    pub(crate) has_more: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct OpenMetadata {
    pub(crate) catalog_id: [u8; 32],
    pub(crate) incarnation: i64,
    pub(crate) r2_prefix: String,
    pub(crate) head_seq: u64,
    pub(crate) snapshot_seq: u64,
    pub(crate) compacted_seq: u64,
    pub(crate) binding_key: Option<Vec<u8>>,
    pub(crate) binding_digest: Option<[u8; 32]>,
    pub(crate) store_policy: Option<JsonValue>,
    pub(crate) history_meta: Option<JsonValue>,
    pub(crate) inline_sync: Option<InlineSync>,
}

impl OpenMetadata {
    pub(crate) fn from_open_json(v: &JsonValue) -> Result<Self, BackendError> {
        let catalog_hex = v.get_str("catalog_id").ok_or(BackendError::Integrity)?;
        let catalog_bytes = hex_decode(catalog_hex).ok_or(BackendError::Integrity)?;
        let catalog_id: [u8; 32] = catalog_bytes
            .try_into()
            .map_err(|_| BackendError::Integrity)?;
        let incarnation = v.get_i64("incarnation").ok_or(BackendError::Integrity)?;
        let r2_prefix = v.get_str("r2_prefix").unwrap_or("").to_owned();
        let schema_version = v.get_i64("schema_version").unwrap_or(SCHEMA_VERSION);
        if schema_version != SCHEMA_VERSION {
            return Err(BackendError::Integrity);
        }
        let head_seq = v.get_u64("head_seq").unwrap_or(0);
        let snapshot_seq = v.get_u64("snapshot_seq").unwrap_or(0);
        let compacted_seq = v.get_u64("compacted_seq").unwrap_or(0);
        let binding_key = match v.opt_str("binding_key") {
            Some(Some(hex)) => Some(hex_decode(hex).ok_or(BackendError::Integrity)?),
            _ => None,
        };
        let binding_digest = binding_key.as_deref().map(compute_snapshot_binding_digest);
        let inline_sync = match v.get("sync") {
            Some(sync_val) if !matches!(sync_val, JsonValue::Null) => {
                let reset_required = sync_val.get_bool("reset_required").unwrap_or(false);
                let has_more = sync_val.get_bool("has_more").unwrap_or(false);
                let entries = sync_val
                    .get("entries")
                    .map(parse_change_entries)
                    .transpose()
                    .map_err(DoError::into_backend)?
                    .unwrap_or_default();
                Some(InlineSync {
                    reset_required,
                    entries,
                    has_more,
                })
            }
            _ => None,
        };
        Ok(Self {
            catalog_id,
            incarnation,
            r2_prefix,
            head_seq,
            snapshot_seq,
            compacted_seq,
            binding_key,
            binding_digest,
            store_policy: v.get("store_policy").cloned(),
            history_meta: v.get("history_meta").cloned(),
            inline_sync,
        })
    }
}

pub(super) enum SnapshotAttemptError {
    FallbackToNdjson,
    Fatal(BackendError),
}

impl From<BackendError> for SnapshotAttemptError {
    fn from(e: BackendError) -> Self {
        Self::Fatal(e)
    }
}

pub(super) fn write_sync_state(
    tx: &Transaction<'_>,
    seq: u64,
    meta: &OpenMetadata,
) -> Result<(), BackendError> {
    tx.prepare_cached(
        "INSERT OR REPLACE INTO cf_sync_state (id, applied_seq, catalog_id, catalog_incarnation, r2_prefix)
         VALUES (1, ?1, ?2, ?3, ?4)",
    )
    .map_err(rows::error)?
    .execute(params![
        seq as i64,
        meta.catalog_id.as_slice(),
        meta.incarnation,
        meta.r2_prefix.as_str(),
    ])
    .map_err(rows::error)?;
    Ok(())
}

pub(super) fn rehydrate_snapshot_stage(
    staging: &Path,
    client: &DoClient,
    meta: &OpenMetadata,
    allow_bin: bool,
    stats: &mut CatalogOpenStats,
) -> Result<(Connection, u64), SnapshotAttemptError> {
    let t_schema = Instant::now();
    let mut stage_conn = open_staging_connection(staging)?;
    ensure_tables_only(&stage_conn)?;
    stats.schema_ns += t_schema.elapsed().as_nanos() as u64;

    let tx = stage_conn
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|e| SnapshotAttemptError::Fatal(rows::error(e)))?;

    let mut snapshot_seq_seen = meta.snapshot_seq;
    let mut ndjson_totals: Option<JsonValue> = None;
    let mut bin_totals = None;
    let mut snapshot_err: Option<BackendError> = None;
    let mut bin_attempted = false;
    let mut bin_err: Option<BackendError> = None;

    let t_stream = Instant::now();
    let mut parse_ns = 0u64;
    let mut apply_ns = 0u64;
    let mut snap_bytes = 0u64;
    let mut snap_rows = 0u64;

    let stream_res = if allow_bin {
        client.stream_snapshot_auto(None, |item| match item {
            SnapshotItem::Binary(reader) => {
                bin_attempted = true;
                match apply_bin_snapshot_stream(reader, &tx, meta) {
                    Ok(out) => {
                        snapshot_seq_seen = out.snapshot_seq;
                        bin_totals = out.totals;
                        snap_bytes = out.bytes_read;
                        snap_rows = out.row_count;
                        apply_ns += out.apply_ns;
                        Ok(())
                    }
                    Err(e) => {
                        bin_err = Some(e);
                        Err(DoError::Local("bin_snapshot_fallback".to_owned()))
                    }
                }
            }
            SnapshotItem::NdjsonLine(line) => {
                apply_ndjson_line(
                    line,
                    &tx,
                    meta,
                    &mut snapshot_seq_seen,
                    &mut ndjson_totals,
                    &mut snapshot_err,
                    &mut parse_ns,
                    &mut apply_ns,
                    &mut snap_bytes,
                    &mut snap_rows,
                );
                Ok(())
            }
        })
    } else {
        client.stream_snapshot(None, |line| {
            apply_ndjson_line(
                line,
                &tx,
                meta,
                &mut snapshot_seq_seen,
                &mut ndjson_totals,
                &mut snapshot_err,
                &mut parse_ns,
                &mut apply_ns,
                &mut snap_bytes,
                &mut snap_rows,
            );
            Ok(())
        })
    };

    let stream_total_ns = t_stream.elapsed().as_nanos() as u64;
    if let Some(err) = bin_err {
        if matches!(err, BackendError::Integrity | BackendError::Stale) {
            return Err(SnapshotAttemptError::FallbackToNdjson);
        }
        return Err(SnapshotAttemptError::Fatal(err));
    }
    match stream_res {
        Ok(()) => {}
        Err(DoError::Http {
            status: 400 | 404 | 501,
            ..
        }) if allow_bin => {
            return Err(SnapshotAttemptError::FallbackToNdjson);
        }
        Err(err) => return Err(SnapshotAttemptError::Fatal(err.into_backend())),
    }

    let fail_or_fallback = |err: BackendError| -> SnapshotAttemptError {
        if allow_bin
            && bin_attempted
            && matches!(err, BackendError::Integrity | BackendError::Stale)
        {
            SnapshotAttemptError::FallbackToNdjson
        } else {
            SnapshotAttemptError::Fatal(err)
        }
    };

    if let Some(err) = snapshot_err {
        return Err(fail_or_fallback(err));
    }

    stats.snapshot_http_ns += stream_total_ns.saturating_sub(parse_ns + apply_ns);
    stats.snapshot_parse_ns += parse_ns;
    stats.snapshot_apply_ns += apply_ns;
    stats.snapshot_bytes += snap_bytes;
    stats.snapshot_rows += snap_rows;

    let t_fin = Instant::now();
    if snapshot_seq_seen < meta.compacted_seq {
        return Err(fail_or_fallback(BackendError::Integrity));
    }
    if let Some(totals) = bin_totals {
        apply_store_totals_row(&tx, totals).map_err(fail_or_fallback)?;
    } else if let Some(totals) = ndjson_totals.as_ref() {
        apply_store_totals(&tx, totals).map_err(fail_or_fallback)?;
    } else {
        tx.execute_batch(
            "UPDATE store_totals SET logical =
             COALESCE((SELECT SUM(logical) FROM \"commit\"), 0)
             + COALESCE((SELECT SUM(logical) FROM layer), 0)
             WHERE id = 1;",
        )
        .map_err(|e| fail_or_fallback(rows::error(e)))?;
    }
    write_sync_state(&tx, snapshot_seq_seen, meta).map_err(fail_or_fallback)?;
    tx.commit().map_err(|e| fail_or_fallback(rows::error(e)))?;
    ensure_indexes_and_triggers(&stage_conn).map_err(fail_or_fallback)?;
    verify_staging_foreign_keys(&stage_conn).map_err(fail_or_fallback)?;
    stats.snapshot_finish_ns += t_fin.elapsed().as_nanos() as u64;
    Ok((stage_conn, snapshot_seq_seen))
}

pub(super) fn cleanup_staging_files(staging_path: &Path) {
    let _ = fs::remove_file(staging_path);
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = staging_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let _ = fs::remove_file(sidecar);
    }
}

pub(super) struct StagingGuard {
    pub(super) path: PathBuf,
    pub(super) armed: bool,
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        if self.armed {
            cleanup_staging_files(&self.path);
        }
    }
}

pub(super) type RehydrateLock = nix::fcntl::Flock<fs::File>;

fn acquire_rehydrate_lock_with_mode(
    store_dir: &Path,
    arg: nix::fcntl::FlockArg,
    create: bool,
) -> Result<Option<RehydrateLock>, BackendError> {
    let lock_path = store_dir.join("catalog.rehydrate.lock");
    let file = match if create {
        fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
    } else {
        fs::OpenOptions::new().read(true).open(&lock_path)
    } {
        Ok(f) => f,
        Err(e) if !create && e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(BackendError::Rejected),
    };
    let mut current = file;
    loop {
        match nix::fcntl::Flock::lock(current, arg) {
            Ok(guard) => return Ok(Some(guard)),
            Err((returned, nix::errno::Errno::EINTR)) => current = returned,
            Err(_) => return Err(BackendError::Rejected),
        }
    }
}

pub(super) fn acquire_rehydrate_lock(store_dir: &Path) -> Result<RehydrateLock, BackendError> {
    acquire_rehydrate_lock_with_mode(store_dir, nix::fcntl::FlockArg::LockExclusive, true)?
        .ok_or(BackendError::Rejected)
}

pub(super) fn acquire_rehydrate_lock_shared(
    store_dir: &Path,
) -> Result<RehydrateLock, BackendError> {
    acquire_rehydrate_lock_with_mode(store_dir, nix::fcntl::FlockArg::LockShared, true)?
        .ok_or(BackendError::Rejected)
}

pub(super) fn acquire_rehydrate_lock_shared_if_exists(store_dir: &Path) -> Option<RehydrateLock> {
    acquire_rehydrate_lock_with_mode(store_dir, nix::fcntl::FlockArg::LockShared, false)
        .ok()
        .flatten()
}
