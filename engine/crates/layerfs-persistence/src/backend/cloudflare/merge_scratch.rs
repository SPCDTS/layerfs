//! Local temporary SQLite scratch for large (> 8 MiB) merge edit records
//! (`<store_dir>/merge/scratch.<pid>.<nonce>.sqlite`).
use super::schema::open_connection;
use crate::backend::error::BackendError;
use crate::backend::sqlite::session::rows;
use crate::storage::merge_records::{Window, MERGE_LEASE, WINDOW};
use layerfs_content::EditRecordKey;
use layerfs_storage::port::PersistenceError;
use rusqlite::{params, Connection, ToSql, TransactionBehavior};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const REMOVE_ROWS: i64 = 4096;
const OWNER: &str = "SELECT 1 FROM merge_operation WHERE operation=?1 AND token=?2";
const KEYS_AFTER: &str = "SELECT r.key FROM merge_operation o LEFT JOIN merge_record r
    ON r.operation=o.operation AND r.kind=?3 AND r.key>?4
    WHERE o.operation=?1 AND o.token=?2 ORDER BY r.key LIMIT 64";
const KEYS_EXCLUDING: &str = "SELECT r.key FROM merge_operation o LEFT JOIN merge_record r
    ON r.operation=o.operation AND r.kind=?3 AND r.key<>?4
    WHERE o.operation=?1 AND o.token=?2 ORDER BY r.key LIMIT 64";
const PUT: &str = "INSERT INTO merge_record(operation,kind,key,value) VALUES(?1,?2,?3,?4)
    ON CONFLICT(operation,kind,key) DO UPDATE SET value=excluded.value";
const DELETE: &str = "DELETE FROM merge_record WHERE operation=?1 AND kind=?2 AND key=?3";
const REMOVE: &str = "DELETE FROM merge_record WHERE operation=?1 AND (kind,key) IN
    (SELECT kind,key FROM merge_record WHERE operation=?1 ORDER BY kind,key LIMIT ?2)";

static SCRATCH_NONCE: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
pub(crate) struct CloudflareScratch {
    db_path: PathBuf,
    conn: Mutex<Option<Connection>>,
}

impl CloudflareScratch {
    pub(crate) fn new(store_dir: &Path) -> Self {
        let merge_dir = store_dir.join("merge");
        let _ = fs::create_dir_all(&merge_dir);
        sweep_stale_files(&merge_dir);
        let nonce = SCRATCH_NONCE.fetch_add(1, Ordering::Relaxed);
        let db_path = merge_dir.join(format!("merge_{}_{nonce}.sqlite", std::process::id()));
        Self {
            db_path,
            conn: Mutex::new(None),
        }
    }

    fn with_conn<T>(
        &self,
        f: impl FnOnce(&mut Connection) -> Result<T, PersistenceError>,
    ) -> Result<T, PersistenceError> {
        let mut guard = self
            .conn
            .lock()
            .map_err(|_| PersistenceError::from(BackendError::Integrity))?;
        if guard.is_none() {
            if let Some(parent) = self.db_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let conn = open_connection(&self.db_path, true).map_err(PersistenceError::from)?;
            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS merge_operation (
                    operation INTEGER PRIMARY KEY AUTOINCREMENT,
                    token BLOB NOT NULL CHECK(length(token)=16),
                    touched INTEGER NOT NULL
                ) STRICT;
                CREATE TABLE IF NOT EXISTS merge_record (
                    operation INTEGER NOT NULL REFERENCES merge_operation(operation) ON DELETE CASCADE,
                    kind INTEGER NOT NULL,
                    key BLOB NOT NULL,
                    value BLOB NOT NULL,
                    PRIMARY KEY (operation, kind, key)
                ) STRICT, WITHOUT ROWID;",
            )
            .map_err(|e| PersistenceError::from(rows::error(e)))?;
            *guard = Some(conn);
        }
        let conn = guard
            .as_mut()
            .ok_or_else(|| PersistenceError::from(BackendError::Integrity))?;
        f(conn)
    }

    pub(crate) fn register(&self) -> Result<(i64, Vec<u8>), PersistenceError> {
        self.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| PersistenceError::from(rows::error(e)))?;
            let (op, token): (i64, Vec<u8>) = tx
                .prepare_cached(
                    "INSERT INTO merge_operation(token,touched) VALUES(randomblob(16),?1)
                     RETURNING operation,token",
                )
                .map_err(|e| PersistenceError::from(rows::error(e)))?
                .query_row(params![now_ms()], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(|e| PersistenceError::from(rows::error(e)))?;
            tx.commit()
                .map_err(|e| PersistenceError::from(rows::error(e)))?;
            Ok((op, token))
        })
    }

    pub(crate) fn remove(&self, operation: i64, token: &[u8]) -> Result<i64, PersistenceError> {
        self.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| PersistenceError::from(rows::error(e)))?;
            owned(&tx, operation, token)?;
            tx.prepare_cached(REMOVE)
                .map_err(|e| PersistenceError::from(rows::error(e)))?
                .execute(params![operation, REMOVE_ROWS])
                .map_err(|e| PersistenceError::from(rows::error(e)))?;
            let changed = tx.changes() as i64;
            if changed == 0 {
                tx.prepare_cached("DELETE FROM merge_operation WHERE operation=?1")
                    .map_err(|e| PersistenceError::from(rows::error(e)))?
                    .execute(params![operation])
                    .map_err(|e| PersistenceError::from(rows::error(e)))?;
            }
            tx.commit()
                .map_err(|e| PersistenceError::from(rows::error(e)))?;
            Ok(changed)
        })
    }

    pub(crate) fn refresh(&self, operation: i64, token: &[u8]) -> Result<(), PersistenceError> {
        self.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| PersistenceError::from(rows::error(e)))?;
            owned(&tx, operation, token)?;
            tx.prepare_cached("UPDATE merge_operation SET touched=?2 WHERE operation=?1")
                .map_err(|e| PersistenceError::from(rows::error(e)))?
                .execute(params![operation, now_ms()])
                .map_err(|e| PersistenceError::from(rows::error(e)))?;
            tx.commit()
                .map_err(|e| PersistenceError::from(rows::error(e)))?;
            Ok(())
        })
    }

    pub(crate) fn keys(
        &self,
        operation: i64,
        token: &[u8],
        window: Window,
        kind: u32,
        bound: &[u8],
    ) -> Result<Vec<Option<Vec<u8>>>, PersistenceError> {
        let sql = match window {
            Window::After => KEYS_AFTER,
            Window::Excluding => KEYS_EXCLUDING,
        };
        let kind = i64::from(kind);
        self.with_conn(|conn| {
            let mut stmt = conn
                .prepare_cached(sql)
                .map_err(|e| PersistenceError::from(rows::error(e)))?;
            let mapped = stmt
                .query_map(params![operation, token, kind, bound], |row| {
                    row.get::<_, Option<Vec<u8>>>(0)
                })
                .map_err(|e| PersistenceError::from(rows::error(e)))?;
            let mut out = Vec::with_capacity(WINDOW);
            for item in mapped {
                out.push(item.map_err(|e| PersistenceError::from(rows::error(e)))?);
            }
            Ok(out)
        })
    }

    pub(crate) fn stored(
        &self,
        operation: i64,
        token: &[u8],
        keys: &[EditRecordKey],
    ) -> Result<Vec<Option<Vec<u8>>>, PersistenceError> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let rows_clause = (0..keys.len())
            .map(|i| format!("(?{},?{},?{})", 3 * i + 3, 3 * i + 4, 3 * i + 5))
            .collect::<Vec<_>>()
            .join(",");
        let sql = format!(
            "WITH k(i,kind,key) AS (VALUES {rows_clause}) SELECT k.i, r.value FROM merge_operation o
             JOIN k LEFT JOIN merge_record r
             ON r.operation=o.operation AND r.kind=k.kind AND r.key=k.key
             WHERE o.operation=?1 AND o.token=?2 ORDER BY k.i"
        );
        let indexes: Vec<i64> = (0..keys.len() as i64).collect();
        let kinds: Vec<i64> = keys.iter().map(|key| i64::from(key.kind)).collect();
        self.with_conn(|conn| {
            let mut values: Vec<&dyn ToSql> = vec![&operation, &token];
            for (i, key) in keys.iter().enumerate() {
                values.push(&indexes[i]);
                values.push(&kinds[i]);
                values.push(&key.key);
            }
            let mut stmt = conn
                .prepare_cached(&sql)
                .map_err(|e| PersistenceError::from(rows::error(e)))?;
            let mapped = stmt
                .query_map(values.as_slice(), |row| row.get::<_, Option<Vec<u8>>>(1))
                .map_err(|e| PersistenceError::from(rows::error(e)))?;
            let mut out = Vec::with_capacity(keys.len());
            for item in mapped {
                out.push(item.map_err(|e| PersistenceError::from(rows::error(e)))?);
            }
            Ok(out)
        })
    }

    pub(crate) fn flush(
        &self,
        operation: i64,
        token: &[u8],
        pending: &BTreeMap<EditRecordKey, Option<Vec<u8>>>,
    ) -> Result<(), PersistenceError> {
        self.with_conn(|conn| {
            let tx = conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(|e| PersistenceError::from(rows::error(e)))?;
            owned(&tx, operation, token)?;
            for (key, value) in pending {
                let kind = i64::from(key.kind);
                let bytes = key.key.as_slice();
                match value {
                    Some(val) => tx
                        .prepare_cached(PUT)
                        .map_err(|e| PersistenceError::from(rows::error(e)))?
                        .execute(params![operation, kind, bytes, val.as_slice()])
                        .map_err(|e| PersistenceError::from(rows::error(e)))?,
                    None => tx
                        .prepare_cached(DELETE)
                        .map_err(|e| PersistenceError::from(rows::error(e)))?
                        .execute(params![operation, kind, bytes])
                        .map_err(|e| PersistenceError::from(rows::error(e)))?,
                };
            }
            tx.commit()
                .map_err(|e| PersistenceError::from(rows::error(e)))?;
            Ok(())
        })
    }
}

impl Drop for CloudflareScratch {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.conn.lock() {
            *guard = None;
        }
        let _ = fs::remove_file(&self.db_path);
        let _ = fs::remove_file(format!("{}-wal", self.db_path.display()));
        let _ = fs::remove_file(format!("{}-shm", self.db_path.display()));
    }
}

fn owned(
    tx: &rusqlite::Transaction<'_>,
    operation: i64,
    token: &[u8],
) -> Result<(), PersistenceError> {
    let mut stmt = tx
        .prepare_cached(OWNER)
        .map_err(|e| PersistenceError::from(rows::error(e)))?;
    let mut rows_iter = stmt
        .query(params![operation, token])
        .map_err(|e| PersistenceError::from(rows::error(e)))?;
    let has_row = rows_iter
        .next()
        .map_err(|e| PersistenceError::from(rows::error(e)))?
        .is_some();
    if !has_row {
        return Err(PersistenceError::Missing);
    }
    Ok(())
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_millis() as i64)
}

fn sweep_stale_files(merge_dir: &Path) {
    let Ok(entries) = fs::read_dir(merge_dir) else {
        return;
    };
    let now = SystemTime::now();
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("merge_") {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if let Ok(modified) = meta.modified() {
            if let Ok(age) = now.duration_since(modified) {
                if age > MERGE_LEASE {
                    let _ = fs::remove_file(&path);
                }
            }
        }
    }
}
