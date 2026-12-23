//! Local replicated SQLite catalog (`<cache_dir>/cloudflare/<store_hash>/catalog.sqlite`).
#[path = "local_catalog_stage.rs"]
mod stage;

use super::catalog_apply::{apply_change_entry, apply_snapshot_row, normalize_r2_prefix};
use super::client::{parse_change_entries, ChangeEntry, DoClient, DoError};
use super::codec::{hex_encode, JsonValue};
use super::schema::{
    ensure_schema, open_connection, open_reader_connection, open_readonly_probe,
    open_staging_connection, prepare_existing_catalog_for_replace, seal_staging_as_wal,
    verify_staging_foreign_keys, SCHEMA_VERSION,
};
use super::snapshot_bin::compute_snapshot_binding_digest;
use crate::backend::error::BackendError;
use crate::backend::sqlite::session::rows;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use sha2::{Digest, Sha256};
use stage::{
    acquire_rehydrate_lock, acquire_rehydrate_lock_shared, acquire_rehydrate_lock_shared_if_exists,
    cleanup_staging_files, rehydrate_snapshot_stage, write_sync_state, RehydrateLock,
    SnapshotAttemptError, StagingGuard,
};
pub(crate) use stage::{CatalogOpenStats, OpenMetadata};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

static REHYDRATE_NONCE: AtomicU64 = AtomicU64::new(1);
const MAX_READER_CONNS: usize = 8;

pub(crate) fn store_hash(store_key: &str) -> String {
    let digest = Sha256::digest(store_key.as_bytes());
    hex_encode(&digest[..16])
}

pub(crate) fn store_cache_dir(cache_dir: &Path, store_key: &str) -> PathBuf {
    cache_dir.join("cloudflare").join(store_hash(store_key))
}

#[derive(Debug)]
pub(crate) struct LocalCatalog {
    store_dir: PathBuf,
    db_path: PathBuf,
    r2_prefix: String,
    binding_key: Mutex<Option<Vec<u8>>>,
    sync_lock: Mutex<()>,
    writer: Mutex<Option<Connection>>,
    readers: Mutex<(u64, Vec<Connection>)>,
    applied_seq: AtomicU64,
    last_stats: Mutex<CatalogOpenStats>,
}

impl LocalCatalog {
    pub(crate) fn open_or_rehydrate(
        cache_dir: &Path,
        client: &DoClient,
        meta: &OpenMetadata,
    ) -> Result<Self, BackendError> {
        let store_dir = store_cache_dir(cache_dir, client.store_key());
        fs::create_dir_all(&store_dir).map_err(|_| BackendError::Rejected)?;
        let db_path = store_dir.join("catalog.sqlite");
        let catalog = Self {
            store_dir,
            db_path,
            r2_prefix: meta.r2_prefix.clone(),
            binding_key: Mutex::new(meta.binding_key.clone()),
            sync_lock: Mutex::new(()),
            writer: Mutex::new(None),
            readers: Mutex::new((1, Vec::with_capacity(MAX_READER_CONNS))),
            applied_seq: AtomicU64::new(0),
            last_stats: Mutex::new(CatalogOpenStats::default()),
        };
        let mut stats = CatalogOpenStats::default();
        let t_total = Instant::now();
        catalog.ensure_current(client, meta, &mut stats)?;
        stats.total_ns = t_total.elapsed().as_nanos() as u64;
        if let Ok(mut g) = catalog.last_stats.lock() {
            *g = stats;
        }
        Ok(catalog)
    }

    pub(crate) fn last_stats(&self) -> CatalogOpenStats {
        self.last_stats.lock().map(|g| *g).unwrap_or_default()
    }

    pub(crate) fn probe_since_seq(
        cache_dir: &Path,
        store_key: &str,
        raw_r2_prefix: &str,
        expected_catalog_id: Option<[u8; 32]>,
    ) -> Option<u64> {
        let (seq, cid, _inc, prefix) = Self::probe_catalog_state(cache_dir, store_key)?;
        if normalize_r2_prefix(&prefix) != normalize_r2_prefix(raw_r2_prefix) {
            return None;
        }
        if let Some(expected_cid) = expected_catalog_id {
            if cid != expected_cid {
                return None;
            }
        }
        Some(seq)
    }

    pub(crate) fn probe_catalog_state(
        cache_dir: &Path,
        store_key: &str,
    ) -> Option<(u64, [u8; 32], i64, String)> {
        let store_dir = store_cache_dir(cache_dir, store_key);
        let db_path = store_dir.join("catalog.sqlite");
        if !db_path.exists() {
            return None;
        }
        let _shared = acquire_rehydrate_lock_shared_if_exists(&store_dir);
        let conn = open_readonly_probe(&db_path).ok()?;
        let mode: String = conn
            .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
            .ok()?;
        if !mode.eq_ignore_ascii_case("wal") {
            return None;
        }
        let row: Option<(i64, Vec<u8>, i64, String)> = conn
            .query_row(
                "SELECT applied_seq, catalog_id, catalog_incarnation, r2_prefix
                 FROM cf_sync_state WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .ok()?;
        let (seq_i64, cid, inc, prefix) = row?;
        if seq_i64 < 0 || inc < 1 {
            return None;
        }
        let cid: [u8; 32] = cid.try_into().ok()?;
        let hm: Option<(Vec<u8>, i64)> = conn
            .query_row(
                "SELECT catalog_id, catalog_incarnation FROM history_meta WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .ok()?;
        if let Some((hm_cid, hm_inc)) = hm {
            if hm_cid.as_slice() != cid.as_slice() || hm_inc != inc {
                return None;
            }
        }
        Some((seq_i64 as u64, cid, inc, prefix))
    }

    pub(crate) fn probe_has_branch(
        cache_dir: &Path,
        store_key: &str,
        project: &str,
        branch: &str,
    ) -> bool {
        let store_dir = store_cache_dir(cache_dir, store_key);
        let db_path = store_dir.join("catalog.sqlite");
        if !db_path.is_file() {
            return false;
        }
        let _shared = acquire_rehydrate_lock_shared_if_exists(&store_dir);
        let Ok(conn) = open_readonly_probe(&db_path) else {
            return false;
        };
        let Ok(mode) = conn.query_row("PRAGMA journal_mode;", [], |r| r.get::<_, String>(0)) else {
            return false;
        };
        if !mode.eq_ignore_ascii_case("wal") {
            return false;
        }
        conn.query_row(
            "SELECT 1
             FROM branch b
             JOIN layer_stack s ON s.layer_stack_id = b.layer_stack_id
             WHERE s.name = ?1
               AND b.name = ?2
               AND NOT EXISTS (SELECT 1 FROM layer_stack_retired r WHERE r.layer_stack_id = s.layer_stack_id)
               AND NOT EXISTS (SELECT 1 FROM branch_retired r WHERE r.branch_id = b.branch_id)
             LIMIT 1",
            params![project, branch],
            |_| Ok(()),
        )
        .optional()
        .ok()
        .flatten()
        .is_some()
    }

    pub(crate) fn store_dir(&self) -> &Path {
        &self.store_dir
    }

    pub(crate) fn applied_seq(&self) -> u64 {
        self.applied_seq.load(Ordering::Acquire)
    }

    pub(crate) fn close_connections(&self) {
        if let Ok(_guard) = self.sync_lock.lock() {
            self.reset_connections_locked();
        }
    }

    fn ensure_current(
        &self,
        client: &DoClient,
        meta: &OpenMetadata,
        stats: &mut CatalogOpenStats,
    ) -> Result<(), BackendError> {
        let _guard = self.sync_lock.lock().map_err(|_| BackendError::Integrity)?;
        let inline_reset = meta.inline_sync.as_ref().is_some_and(|s| s.reset_required);
        if !inline_reset && self.db_path.exists() {
            let t_probe = Instant::now();
            let shared_lock = acquire_rehydrate_lock_shared(&self.store_dir)?;
            match self.check_existing_matches(meta) {
                Ok(seq) => {
                    stats.probe_ns += t_probe.elapsed().as_nanos() as u64;
                    if seq >= meta.head_seq {
                        self.ensure_reader_open_locked()?;
                        stats.warm_hit = true;
                        self.applied_seq.store(seq, Ordering::Release);
                        drop(shared_lock);
                        return Ok(());
                    }
                }
                Err(BackendError::Busy) => return Err(BackendError::Busy),
                Err(_) => stats.probe_ns += t_probe.elapsed().as_nanos() as u64,
            }
            drop(shared_lock);
        }
        let lock = acquire_rehydrate_lock(&self.store_dir)?;
        self.reset_connections_locked();
        if !inline_reset && self.db_path.exists() {
            match self.check_existing_matches(meta) {
                Ok(seq) => {
                    self.ensure_reader_open_locked()?;
                    stats.warm_hit = true;
                    self.applied_seq.store(seq, Ordering::Release);
                    if seq < meta.head_seq {
                        self.finish_sync_from_open(client, meta, Some(&lock), Some(stats))?;
                        if let Ok(mut w) = self.writer.lock() {
                            *w = None;
                        }
                    }
                    drop(lock);
                    return Ok(());
                }
                Err(BackendError::Busy) => return Err(BackendError::Busy),
                Err(_) => {}
            }
        }
        let base_seq = self.rehydrate_without_sync_locked(client, meta, stats)?;
        if base_seq < meta.head_seq {
            if meta.snapshot_seq == 0 {
                self.sync_locked_with_stats(client, 2, Some(&lock), Some(stats))?;
            } else {
                self.finish_sync_from_open(client, meta, Some(&lock), Some(stats))?;
            }
            if let Ok(mut w) = self.writer.lock() {
                *w = None;
            }
        }
        drop(lock);
        Ok(())
    }

    fn finish_sync_from_open(
        &self,
        client: &DoClient,
        meta: &OpenMetadata,
        held_lock: Option<&RehydrateLock>,
        mut stats: Option<&mut CatalogOpenStats>,
    ) -> Result<u64, BackendError> {
        if let Some(inline) = meta.inline_sync.as_ref() {
            if !inline.reset_required {
                let current_seq = self.applied_seq();
                let unapplied_count = inline
                    .entries
                    .iter()
                    .filter(|e| e.seq > current_seq)
                    .count() as u64;
                let t0 = Instant::now();
                let (seq, gap) = if unapplied_count == 0 {
                    (current_seq, false)
                } else {
                    let res = self.apply_entries_locked(&inline.entries, false)?;
                    self.applied_seq.store(res.0, Ordering::Release);
                    if let Some(s) = stats.as_deref_mut() {
                        s.sync_entries += unapplied_count;
                        s.sync_apply_ns += t0.elapsed().as_nanos() as u64;
                    }
                    res
                };
                if !gap && !inline.has_more && seq >= meta.head_seq {
                    self.checkpoint_passive();
                    return Ok(seq);
                }
            }
        }
        self.sync_locked_with_stats(client, 2, held_lock, stats)
    }

    fn check_existing_matches(&self, meta: &OpenMetadata) -> Result<u64, BackendError> {
        let conn = open_readonly_probe(&self.db_path)?;
        let mode: String = conn
            .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
            .map_err(|e| match rows::error(e) {
                BackendError::Busy => BackendError::Busy,
                _ => BackendError::Stale,
            })?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(BackendError::Stale);
        }
        let row: Option<(i64, Vec<u8>, i64, String)> = conn
            .query_row(
                "SELECT applied_seq, catalog_id, catalog_incarnation, r2_prefix
                 FROM cf_sync_state WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|e| match rows::error(e) {
                BackendError::Busy => BackendError::Busy,
                _ => BackendError::Stale,
            })?;
        let Some((seq_i64, cid, inc, prefix)) = row else {
            return Err(BackendError::Stale);
        };
        if seq_i64 < 0
            || cid.as_slice() != meta.catalog_id
            || inc != meta.incarnation
            || normalize_r2_prefix(&prefix) != normalize_r2_prefix(&meta.r2_prefix)
        {
            return Err(BackendError::Stale);
        }
        let seq = seq_i64 as u64;
        if seq < meta.compacted_seq {
            return Err(BackendError::Stale);
        }
        Ok(seq)
    }

    fn ensure_reader_open_locked(&self) -> Result<(), BackendError> {
        let needs_seed = self
            .readers
            .lock()
            .map_err(|_| BackendError::Integrity)?
            .1
            .is_empty();
        if needs_seed {
            let conn = open_reader_connection(&self.db_path)?;
            if let Ok(mut pool) = self.readers.lock() {
                if pool.1.len() < MAX_READER_CONNS {
                    pool.1.push(conn);
                }
            }
        }
        Ok(())
    }

    fn reset_connections_locked(&self) {
        if let Ok(mut w) = self.writer.lock() {
            *w = None;
        }
        if let Ok(mut pool) = self.readers.lock() {
            pool.0 = pool.0.wrapping_add(1);
            pool.1.clear();
        }
    }

    fn rehydrate_without_sync_locked(
        &self,
        client: &DoClient,
        meta: &OpenMetadata,
        stats: &mut CatalogOpenStats,
    ) -> Result<u64, BackendError> {
        self.reset_connections_locked();
        let nonce = REHYDRATE_NONCE.fetch_add(1, Ordering::Relaxed);
        let staging = self.store_dir.join(format!(
            "catalog.staging.{}.{nonce}.sqlite",
            std::process::id()
        ));
        cleanup_staging_files(&staging);
        let mut staging_guard = StagingGuard {
            path: staging.clone(),
            armed: true,
        };

        let (stage_conn, base_seq) = if meta.snapshot_seq > 0 {
            stats.used_snapshot = true;
            match rehydrate_snapshot_stage(&staging, client, meta, true, stats) {
                Ok(res) => res,
                Err(SnapshotAttemptError::FallbackToNdjson) => {
                    cleanup_staging_files(&staging);
                    match rehydrate_snapshot_stage(&staging, client, meta, false, stats) {
                        Ok(res) => res,
                        Err(SnapshotAttemptError::FallbackToNdjson) => {
                            return Err(BackendError::Integrity);
                        }
                        Err(SnapshotAttemptError::Fatal(err)) => return Err(err),
                    }
                }
                Err(SnapshotAttemptError::Fatal(err)) => return Err(err),
            }
        } else {
            let t_schema = Instant::now();
            let mut stage_conn = open_staging_connection(&staging)?;
            ensure_schema(&stage_conn)?;
            stats.schema_ns += t_schema.elapsed().as_nanos() as u64;

            let t_fin = Instant::now();
            let tx = stage_conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(rows::error)?;
            if let Some(sp) = meta.store_policy.as_ref() {
                let _ = apply_snapshot_row(&tx, "store_policy", sp)?;
            }
            if let Some(hm) = meta.history_meta.as_ref() {
                let _ = apply_snapshot_row(&tx, "history_meta", hm)?;
            }
            let mut seq = 0u64;
            if let Some(inline) = meta.inline_sync.as_ref() {
                if !inline.reset_required && !inline.entries.is_empty() {
                    let t_apply = Instant::now();
                    let mut applied_count = 0u64;
                    for entry in &inline.entries {
                        if entry.seq <= seq {
                            continue;
                        }
                        if entry.seq != seq + 1 {
                            break;
                        }
                        apply_change_entry(&tx, entry)?;
                        seq = entry.seq;
                        applied_count += 1;
                    }
                    stats.sync_entries += applied_count;
                    stats.sync_apply_ns += t_apply.elapsed().as_nanos() as u64;
                }
            }
            write_sync_state(&tx, seq, meta)?;
            tx.commit().map_err(rows::error)?;
            verify_staging_foreign_keys(&stage_conn)?;
            stats.snapshot_finish_ns += t_fin.elapsed().as_nanos() as u64;
            (stage_conn, seq)
        };

        let t_fin2 = Instant::now();
        // Seal staging cleanly in WAL mode with zero sidecars before atomic rename,
        // and checkpoint/close any prior catalog.sqlite via SQLite itself (no manual sidecar unlink).
        seal_staging_as_wal(stage_conn)?;
        if let Ok(mut pool) = self.readers.lock() {
            pool.1.clear();
        }
        prepare_existing_catalog_for_replace(&self.db_path)?;
        fs::rename(&staging, &self.db_path).map_err(|_| BackendError::Rejected)?;
        staging_guard.armed = false;
        // Increment reader generation and clear stale pool immediately after rename
        // so concurrent readers never observe pre-rename connections even if reopening fails.
        if let Ok(mut pool) = self.readers.lock() {
            pool.0 = pool.0.wrapping_add(1);
            pool.1.clear();
        }
        // Keep `wal_init_conn` open until after `open_reader_connection` acquires its handle so
        // closing the write handle under `catalog.rehydrate.lock` never triggers last-close WAL teardown races.
        let wal_init_conn = open_connection(&self.db_path, false)?;
        let reader_conn = open_reader_connection(&self.db_path)?;
        if let Ok(mut pool) = self.readers.lock() {
            pool.1.push(reader_conn);
        }
        if base_seq < meta.head_seq {
            if let Ok(mut w) = self.writer.lock() {
                *w = Some(wal_init_conn);
            }
        } else {
            let _ = wal_init_conn.close();
        }
        stats.snapshot_finish_ns += t_fin2.elapsed().as_nanos() as u64;

        self.applied_seq.store(base_seq, Ordering::Release);
        Ok(base_seq)
    }

    pub(crate) fn sync(&self, client: &DoClient) -> Result<u64, BackendError> {
        let _guard = self.sync_lock.lock().map_err(|_| BackendError::Integrity)?;
        self.sync_locked(client)
    }

    pub(crate) fn apply_piggybacked(
        &self,
        client: &DoClient,
        entries: &[ChangeEntry],
    ) -> Result<u64, BackendError> {
        if entries.is_empty() {
            return Ok(self.applied_seq());
        }
        let _guard = self.sync_lock.lock().map_err(|_| BackendError::Integrity)?;
        let cached = self.applied_seq.load(Ordering::Acquire);
        if cached == 0 || entries[0].seq > cached + 1 {
            let current = self.read_applied_seq_locked()?;
            let first_unapplied = entries.iter().find(|e| e.seq > current);
            if let Some(first) = first_unapplied {
                if first.seq > current + 1 {
                    let _ = self.sync_locked(client)?;
                }
            } else {
                self.applied_seq.store(current, Ordering::Release);
                return Ok(current);
            }
        }

        let needs_sync = self.apply_entries_locked(entries, false)?;
        self.applied_seq.store(needs_sync.0, Ordering::Release);
        if needs_sync.1 {
            return self.sync_locked(client);
        }
        Ok(needs_sync.0)
    }

    fn apply_entries_locked(
        &self,
        entries: &[ChangeEntry],
        fail_on_gap: bool,
    ) -> Result<(u64, bool), BackendError> {
        self.with_writer_conn_locked(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(rows::error)?;
            let mut seq = read_seq_in_tx(&tx)?;
            let mut gap = false;
            for entry in entries {
                if entry.seq <= seq {
                    continue;
                }
                if entry.seq != seq + 1 {
                    if fail_on_gap {
                        return Err(BackendError::Stale);
                    }
                    gap = true;
                    break;
                }
                apply_change_entry(&tx, entry)?;
                seq = entry.seq;
            }
            tx.prepare_cached("UPDATE cf_sync_state SET applied_seq = ?1 WHERE id = 1")
                .map_err(rows::error)?
                .execute(params![seq as i64])
                .map_err(rows::error)?;
            tx.commit().map_err(rows::error)?;
            Ok((seq, gap))
        })
    }

    fn reset_from_open_with_lock(
        &self,
        client: &DoClient,
        _lock: &RehydrateLock,
        stats: Option<&mut CatalogOpenStats>,
    ) -> Result<(u64, u64), BackendError> {
        let mut open_fields = vec![
            ("schema_version", JsonValue::Int(SCHEMA_VERSION)),
            ("r2_prefix", JsonValue::Str(self.r2_prefix.clone())),
            ("cold_inline_sync", JsonValue::Bool(true)),
            ("sync_limit", JsonValue::Int(256)),
        ];
        let known_binding = self.binding_key.lock().ok().and_then(|g| g.clone());
        if let Some(ref b) = known_binding {
            open_fields.push(("binding_key", JsonValue::Str(hex_encode(b))));
        } else {
            open_fields.push(("discover", JsonValue::Bool(true)));
        }
        let open_json = client
            .post_checked("/v1/open", &JsonValue::object(open_fields))
            .map_err(DoError::into_backend)?;
        let mut meta = OpenMetadata::from_open_json(&open_json)?;
        if meta.binding_digest.is_none() {
            meta.binding_digest = known_binding
                .as_deref()
                .map(compute_snapshot_binding_digest);
        }
        if meta.binding_key.is_some() {
            if let Ok(mut g) = self.binding_key.lock() {
                *g = meta.binding_key.clone();
            }
        }
        self.reset_connections_locked();
        if self.db_path.exists() {
            match self.check_existing_matches(&meta) {
                Ok(seq) => {
                    self.ensure_reader_open_locked()?;
                    self.applied_seq.store(seq, Ordering::Release);
                    return Ok((seq, meta.head_seq));
                }
                Err(BackendError::Busy) => return Err(BackendError::Busy),
                Err(_) => {}
            }
        }
        let mut local_stats = CatalogOpenStats::default();
        let seq = {
            let st = stats.unwrap_or(&mut local_stats);
            self.rehydrate_without_sync_locked(client, &meta, st)?
        };
        Ok((seq, meta.head_seq))
    }

    fn sync_locked(&self, client: &DoClient) -> Result<u64, BackendError> {
        self.sync_locked_with_stats(client, 2, None, None)
    }

    fn sync_locked_with_stats(
        &self,
        client: &DoClient,
        mut reset_budget: u8,
        held_lock: Option<&RehydrateLock>,
        mut stats: Option<&mut CatalogOpenStats>,
    ) -> Result<u64, BackendError> {
        let mut after_seq = self.read_applied_seq_locked()?;
        loop {
            let t_rpc = Instant::now();
            let reply = match client
                .get_checked(&format!("/v1/sync?after_seq={after_seq}&limit=256"))
            {
                Ok(v) => {
                    if let Some(s) = stats.as_deref_mut() {
                        s.sync_rpc_ns += t_rpc.elapsed().as_nanos() as u64;
                    }
                    v
                }
                Err(DoError::Http {
                    status: 409,
                    ref code,
                    ..
                }) if code == "compacted"
                    || code == "stale_store"
                    || code == "incarnation_mismatch" =>
                {
                    if reset_budget == 0 {
                        return Err(BackendError::Stale);
                    }
                    reset_budget -= 1;
                    let (seq, head_seq) = if let Some(lock) = held_lock {
                        self.reset_from_open_with_lock(client, lock, stats.as_deref_mut())?
                    } else {
                        let lock = acquire_rehydrate_lock(&self.store_dir)?;
                        let res =
                            self.reset_from_open_with_lock(client, &lock, stats.as_deref_mut())?;
                        drop(lock);
                        res
                    };
                    after_seq = seq;
                    if after_seq >= head_seq {
                        break;
                    }
                    continue;
                }
                Err(err) => return Err(err.into_backend()),
            };
            if reply.get_bool("reset_required") == Some(true) {
                if reset_budget == 0 {
                    return Err(BackendError::Stale);
                }
                reset_budget -= 1;
                let (seq, head_seq) = if let Some(lock) = held_lock {
                    self.reset_from_open_with_lock(client, lock, stats.as_deref_mut())?
                } else {
                    let lock = acquire_rehydrate_lock(&self.store_dir)?;
                    let res =
                        self.reset_from_open_with_lock(client, &lock, stats.as_deref_mut())?;
                    drop(lock);
                    res
                };
                after_seq = seq;
                if after_seq >= head_seq {
                    break;
                }
                continue;
            }
            let head_seq = reply.get_u64("head_seq").unwrap_or(after_seq);
            let has_more = reply.get_bool("has_more").unwrap_or(false);
            let t_apply = Instant::now();
            let entries = reply
                .get("entries")
                .map(parse_change_entries)
                .transpose()
                .map_err(DoError::into_backend)?
                .unwrap_or_default();

            if !entries.is_empty() {
                if let Some(s) = stats.as_deref_mut() {
                    s.sync_entries += entries.len() as u64;
                }
                after_seq = self.apply_entries_locked(&entries, true)?.0;
            }
            if let Some(s) = stats.as_deref_mut() {
                s.sync_apply_ns += t_apply.elapsed().as_nanos() as u64;
            }
            self.applied_seq.store(after_seq, Ordering::Release);

            if !has_more && after_seq >= head_seq {
                break;
            }
            if entries.is_empty() {
                break;
            }
        }
        self.checkpoint_passive();
        Ok(after_seq)
    }

    fn read_applied_seq_locked(&self) -> Result<u64, BackendError> {
        self.with_reader_conn(|conn| {
            let seq: i64 = conn
                .prepare_cached("SELECT applied_seq FROM cf_sync_state WHERE id = 1")
                .map_err(rows::error)?
                .query_row([], |r| r.get(0))
                .map_err(rows::error)?;
            Ok(seq.max(0) as u64)
        })
    }

    fn checkpoint_passive(&self) {
        if let Ok(mut guard) = self.writer.lock() {
            if let Some(conn) = guard.as_mut() {
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
            }
        }
    }

    pub(crate) fn with_reader_conn<T>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        let (epoch, maybe_conn) = {
            let mut pool = self.readers.lock().map_err(|_| BackendError::Integrity)?;
            (pool.0, pool.1.pop())
        };
        let conn = match maybe_conn {
            Some(c) => c,
            None => open_reader_connection(&self.db_path)?,
        };
        let mut lease = ReaderLease {
            catalog: self,
            epoch,
            conn: Some(conn),
        };
        let conn_ref = lease.conn.as_mut().ok_or(BackendError::Integrity)?;
        f(conn_ref)
    }

    fn with_writer_conn_locked<T>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        let mut guard = self.writer.lock().map_err(|_| BackendError::Integrity)?;
        if guard.is_none() {
            *guard = Some(open_connection(&self.db_path, false)?);
        }
        let conn = guard.as_mut().ok_or(BackendError::Integrity)?;
        f(conn)
    }

    pub(crate) fn with_read_tx<T>(
        &self,
        f: impl FnOnce(&Transaction<'_>) -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        self.with_reader_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Deferred)
                .map_err(rows::error)?;
            let out = f(&tx)?;
            tx.commit().map_err(rows::error)?;
            Ok(out)
        })
    }

    pub(crate) fn catalog_bytes(&self) -> Result<u64, BackendError> {
        self.with_read_tx(|tx| {
            let page_count: i64 = tx
                .query_row("PRAGMA page_count", [], |r| r.get(0))
                .map_err(rows::error)?;
            let page_size: i64 = tx
                .query_row("PRAGMA page_size", [], |r| r.get(0))
                .map_err(rows::error)?;
            Ok((page_count.max(0) as u64) * (page_size.max(0) as u64))
        })
    }
}

struct ReaderLease<'a> {
    catalog: &'a LocalCatalog,
    epoch: u64,
    conn: Option<Connection>,
}

impl Drop for ReaderLease<'_> {
    fn drop(&mut self) {
        let Some(conn) = self.conn.take() else {
            return;
        };
        if !conn.is_autocommit() {
            return;
        }
        if let Ok(mut pool) = self.catalog.readers.lock() {
            if pool.0 == self.epoch && pool.1.len() < MAX_READER_CONNS {
                pool.1.push(conn);
            }
        }
    }
}

fn read_seq_in_tx(tx: &Transaction<'_>) -> Result<u64, BackendError> {
    let seq: i64 = tx
        .prepare_cached("SELECT applied_seq FROM cf_sync_state WHERE id = 1")
        .map_err(rows::error)?
        .query_row([], |r| r.get(0))
        .map_err(rows::error)?;
    Ok(seq.max(0) as u64)
}
