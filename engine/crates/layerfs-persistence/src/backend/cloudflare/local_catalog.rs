//! Local replicated SQLite catalog (`<cache_dir>/cloudflare/<store_hash>/catalog.sqlite`).
use super::catalog_apply::{apply_change_entry, apply_snapshot_row, apply_store_totals};
use super::client::{parse_change_entries, ChangeEntry, DoClient, DoError};
use super::codec::{hex_decode, hex_encode, JsonValue};
use super::schema::{ensure_schema, open_connection, open_readonly_probe, SCHEMA_VERSION};
use crate::backend::error::BackendError;
use crate::backend::sqlite::session::rows;
use rusqlite::{params, Connection, OptionalExtension, Transaction, TransactionBehavior};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

static REHYDRATE_NONCE: AtomicU64 = AtomicU64::new(1);
const MAX_READER_CONNS: usize = 8;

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
            store_policy: v.get("store_policy").cloned(),
            history_meta: v.get("history_meta").cloned(),
            inline_sync,
        })
    }
}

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
    sync_lock: Mutex<()>,
    writer: Mutex<Option<Connection>>,
    readers: Mutex<(u64, Vec<Connection>)>,
    applied_seq: AtomicU64,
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
            sync_lock: Mutex::new(()),
            writer: Mutex::new(None),
            readers: Mutex::new((1, Vec::with_capacity(MAX_READER_CONNS))),
            applied_seq: AtomicU64::new(0),
        };
        catalog.ensure_current(client, meta)?;
        Ok(catalog)
    }

    pub(crate) fn probe_since_seq(
        cache_dir: &Path,
        store_key: &str,
        raw_r2_prefix: &str,
        expected_catalog_id: Option<[u8; 32]>,
    ) -> Option<u64> {
        let db_path = store_cache_dir(cache_dir, store_key).join("catalog.sqlite");
        if !db_path.exists() {
            return None;
        }
        let conn = open_readonly_probe(&db_path).ok()?;
        let row: Option<(i64, Vec<u8>, String)> = conn
            .query_row(
                "SELECT applied_seq, catalog_id, r2_prefix FROM cf_sync_state WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .ok()?;
        let (seq_i64, cid, prefix) = row?;
        if seq_i64 < 0 || (prefix != raw_r2_prefix && prefix != normalize_r2_prefix(raw_r2_prefix))
        {
            return None;
        }
        if let Some(expected_cid) = expected_catalog_id {
            if cid.as_slice() != expected_cid {
                return None;
            }
        }
        Some(seq_i64 as u64)
    }

    pub(crate) fn store_dir(&self) -> &Path {
        &self.store_dir
    }

    pub(crate) fn applied_seq(&self) -> u64 {
        self.applied_seq.load(Ordering::Acquire)
    }

    fn ensure_current(&self, client: &DoClient, meta: &OpenMetadata) -> Result<(), BackendError> {
        let _guard = self.sync_lock.lock().map_err(|_| BackendError::Integrity)?;
        let inline_reset = meta.inline_sync.as_ref().is_some_and(|s| s.reset_required);
        if !inline_reset && self.db_path.exists() {
            if let Ok(seq) = self.check_existing_matches(meta) {
                self.applied_seq.store(seq, Ordering::Release);
                if seq < meta.head_seq {
                    self.finish_sync_from_open(client, meta)?;
                }
                self.seed_reader_pool_if_empty()?;
                return Ok(());
            }
        }
        let lock = acquire_rehydrate_lock(&self.store_dir)?;
        self.reset_connections_locked();
        if !inline_reset && self.db_path.exists() {
            if let Ok(seq) = self.check_existing_matches(meta) {
                self.applied_seq.store(seq, Ordering::Release);
                if seq < meta.head_seq {
                    self.finish_sync_from_open(client, meta)?;
                }
                self.seed_reader_pool_if_empty()?;
                drop(lock);
                return Ok(());
            }
        }
        let base_seq = self.rehydrate_without_sync_locked(client, meta)?;
        if base_seq < meta.head_seq {
            self.sync_locked(client)?;
        }
        drop(lock);
        Ok(())
    }

    fn finish_sync_from_open(
        &self,
        client: &DoClient,
        meta: &OpenMetadata,
    ) -> Result<u64, BackendError> {
        if let Some(inline) = meta.inline_sync.as_ref() {
            if !inline.reset_required {
                let (seq, gap) = if inline.entries.is_empty() {
                    (self.applied_seq(), false)
                } else {
                    let res = self.apply_entries_locked(&inline.entries, false)?;
                    self.applied_seq.store(res.0, Ordering::Release);
                    res
                };
                if !gap && !inline.has_more && seq >= meta.head_seq {
                    self.checkpoint_passive();
                    return Ok(seq);
                }
            }
        }
        self.sync_locked(client)
    }

    fn check_existing_matches(&self, meta: &OpenMetadata) -> Result<u64, BackendError> {
        let conn = open_readonly_probe(&self.db_path)?;
        let row: Option<(i64, Vec<u8>, i64, String)> = conn
            .query_row(
                "SELECT applied_seq, catalog_id, catalog_incarnation, r2_prefix
                 FROM cf_sync_state WHERE id = 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()
            .map_err(|_| BackendError::Stale)?;
        let Some((seq_i64, cid, inc, prefix)) = row else {
            return Err(BackendError::Stale);
        };
        if seq_i64 < 0
            || cid.as_slice() != meta.catalog_id
            || inc != meta.incarnation
            || prefix != meta.r2_prefix
        {
            return Err(BackendError::Stale);
        }
        let seq = seq_i64 as u64;
        if seq < meta.compacted_seq {
            return Err(BackendError::Stale);
        }
        Ok(seq)
    }

    fn reset_connections_locked(&self) {
        if let Ok(mut w) = self.writer.lock() {
            *w = None;
        }
        if let Ok(mut r) = self.readers.lock() {
            r.0 = r.0.wrapping_add(1);
            r.1.clear();
        }
    }

    fn seed_reader_pool_if_empty(&self) -> Result<(), BackendError> {
        let needs_seed = self
            .readers
            .lock()
            .map_err(|_| BackendError::Integrity)?
            .1
            .is_empty();
        if needs_seed {
            let conn = open_reader_connection(&self.db_path)?;
            if let Ok(mut r) = self.readers.lock() {
                if r.1.len() < MAX_READER_CONNS {
                    r.1.push(conn);
                }
            }
        }
        Ok(())
    }

    fn rehydrate_without_sync_locked(
        &self,
        client: &DoClient,
        meta: &OpenMetadata,
    ) -> Result<u64, BackendError> {
        self.reset_connections_locked();
        let nonce = REHYDRATE_NONCE.fetch_add(1, Ordering::Relaxed);
        let staging = self.store_dir.join(format!(
            "catalog.staging.{}.{nonce}.sqlite",
            std::process::id()
        ));
        cleanup_sqlite_files(&staging);
        let mut staging_guard = StagingGuard {
            path: staging.clone(),
            armed: true,
        };

        let mut stage_conn = open_connection(&staging, true)?;
        ensure_schema(&stage_conn)?;

        let base_seq: u64 = if meta.snapshot_seq > 0 {
            let tx = stage_conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(rows::error)?;
            tx.execute_batch("PRAGMA defer_foreign_keys = ON;")
                .map_err(rows::error)?;
            let mut snapshot_seq_seen = meta.snapshot_seq;
            let mut totals_row: Option<JsonValue> = None;
            let mut snapshot_err: Option<BackendError> = None;

            client
                .stream_snapshot(None, |line| {
                    let val = match JsonValue::parse(line) {
                        Ok(v) => v,
                        Err(_) => {
                            snapshot_err = Some(BackendError::Integrity);
                            return Ok(());
                        }
                    };
                    match val.get_str("type") {
                        Some("header") => {
                            if let Some(s) = val.get_u64("snapshot_seq") {
                                snapshot_seq_seen = s;
                            }
                            if let Some(sv) = val.get_i64("schema_version") {
                                if sv != SCHEMA_VERSION {
                                    snapshot_err = Some(BackendError::Integrity);
                                }
                            }
                        }
                        Some("row") => {
                            let Some(table) = val.get_str("table") else {
                                snapshot_err = Some(BackendError::Integrity);
                                return Ok(());
                            };
                            let Some(row) = val.get("row") else {
                                snapshot_err = Some(BackendError::Integrity);
                                return Ok(());
                            };
                            match apply_snapshot_row(&tx, table, row) {
                                Ok(Some(totals)) => totals_row = Some(totals),
                                Ok(None) => {}
                                Err(err) => snapshot_err = Some(err),
                            }
                        }
                        Some("footer") => {
                            if let Some(s) = val.get_u64("snapshot_seq") {
                                snapshot_seq_seen = s;
                            }
                        }
                        _ => snapshot_err = Some(BackendError::Integrity),
                    }
                    Ok(())
                })
                .map_err(DoError::into_backend)?;
            if let Some(err) = snapshot_err {
                return Err(err);
            }
            if let Some(totals) = totals_row.as_ref() {
                apply_store_totals(&tx, totals)?;
            }
            write_sync_state(&tx, snapshot_seq_seen, meta)?;
            tx.commit().map_err(rows::error)?;
            snapshot_seq_seen
        } else {
            let tx = stage_conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(rows::error)?;
            if let Some(sp) = meta.store_policy.as_ref() {
                let _ = apply_snapshot_row(&tx, "store_policy", sp)?;
            }
            if let Some(hm) = meta.history_meta.as_ref() {
                let _ = apply_snapshot_row(&tx, "history_meta", hm)?;
            }
            write_sync_state(&tx, 0, meta)?;
            tx.commit().map_err(rows::error)?;
            0
        };

        stage_conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;")
            .map_err(rows::error)?;
        drop(stage_conn);

        cleanup_sidecars(&self.db_path);
        fs::rename(&staging, &self.db_path).map_err(|_| BackendError::Rejected)?;
        staging_guard.armed = false;
        cleanup_sidecars(&staging);
        // Switch newly renamed catalog.sqlite into WAL mode while still holding
        // `catalog.rehydrate.lock` so concurrent openers never contend on WAL init.
        let reader_conn = open_reader_connection(&self.db_path)?;
        if let Ok(mut r) = self.readers.lock() {
            r.1.clear();
            r.1.push(reader_conn);
        }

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

    fn reset_from_open_locked(&self, client: &DoClient) -> Result<(u64, u64), BackendError> {
        let open_json = client
            .post_checked(
                "/v1/open",
                &JsonValue::object([("discover", JsonValue::Bool(true))]),
            )
            .map_err(DoError::into_backend)?;
        let meta = OpenMetadata::from_open_json(&open_json)?;
        let lock = acquire_rehydrate_lock(&self.store_dir)?;
        self.reset_connections_locked();
        if self.db_path.exists() {
            if let Ok(seq) = self.check_existing_matches(&meta) {
                self.applied_seq.store(seq, Ordering::Release);
                drop(lock);
                return Ok((seq, meta.head_seq));
            }
        }
        let seq = self.rehydrate_without_sync_locked(client, &meta)?;
        drop(lock);
        Ok((seq, meta.head_seq))
    }

    fn sync_locked(&self, client: &DoClient) -> Result<u64, BackendError> {
        self.sync_locked_with_budget(client, 2)
    }

    fn sync_locked_with_budget(
        &self,
        client: &DoClient,
        mut reset_budget: u8,
    ) -> Result<u64, BackendError> {
        let mut after_seq = self.read_applied_seq_locked()?;
        loop {
            let reply =
                match client.get_checked(&format!("/v1/sync?after_seq={after_seq}&limit=256")) {
                    Ok(v) => v,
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
                        let (seq, head_seq) = self.reset_from_open_locked(client)?;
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
                let (seq, head_seq) = self.reset_from_open_locked(client)?;
                after_seq = seq;
                if after_seq >= head_seq {
                    break;
                }
                continue;
            }
            let head_seq = reply.get_u64("head_seq").unwrap_or(after_seq);
            let has_more = reply.get_bool("has_more").unwrap_or(false);
            let entries = reply
                .get("entries")
                .map(parse_change_entries)
                .transpose()
                .map_err(DoError::into_backend)?
                .unwrap_or_default();

            if !entries.is_empty() {
                after_seq = self.apply_entries_locked(&entries, true)?.0;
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

    fn with_reader_conn<T>(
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

fn open_reader_connection(path: &Path) -> Result<Connection, BackendError> {
    let conn = open_connection(path, false)?;
    conn.execute_batch("PRAGMA query_only = ON;")
        .map_err(rows::error)?;
    Ok(conn)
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

fn write_sync_state(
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

fn normalize_r2_prefix(raw: &str) -> String {
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}/")
    }
}

fn cleanup_sidecars(db_path: &Path) {
    let wal = PathBuf::from(format!("{}-wal", db_path.display()));
    let shm = PathBuf::from(format!("{}-shm", db_path.display()));
    let _ = fs::remove_file(&wal);
    let _ = fs::remove_file(&shm);
}

fn cleanup_sqlite_files(db_path: &Path) {
    let _ = fs::remove_file(db_path);
    cleanup_sidecars(db_path);
}

struct StagingGuard {
    path: PathBuf,
    armed: bool,
}

impl Drop for StagingGuard {
    fn drop(&mut self) {
        if self.armed {
            cleanup_sqlite_files(&self.path);
        }
    }
}

fn acquire_rehydrate_lock(store_dir: &Path) -> Result<nix::fcntl::Flock<fs::File>, BackendError> {
    let lock_path = store_dir.join("catalog.rehydrate.lock");
    let mut file = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|_| BackendError::Rejected)?;
    loop {
        match nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusive) {
            Ok(guard) => return Ok(guard),
            Err((returned, nix::errno::Errno::EINTR)) => file = returned,
            Err(_) => return Err(BackendError::Rejected),
        }
    }
}
