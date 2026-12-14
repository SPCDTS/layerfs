//! Local replicated SQLite catalog schema (`catalog.sqlite`) matching the
//! Cloudflare Durable Object schema (`cloudflare/worker/src/schema.ts`).
use crate::backend::error::BackendError;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use std::path::Path;

pub(crate) const SCHEMA_VERSION: i64 = 1;

const TABLE_SCHEMA_BATCH: &str = "
    CREATE TABLE IF NOT EXISTS pack (
        pack_id INTEGER PRIMARY KEY CHECK(pack_id>0),
        domain INTEGER NOT NULL CHECK(domain IN(0,1)),
        digest BLOB NOT NULL CHECK(length(digest)=32),
        length INTEGER NOT NULL CHECK(length BETWEEN 32 AND 16781312),
        directory BLOB NOT NULL CHECK(length(directory) BETWEEN 24 AND length),
        CHECK(domain=1 OR length<=262144)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS store_policy (
        id INTEGER PRIMARY KEY CHECK(id=1),
        schema_version INTEGER NOT NULL CHECK(schema_version=1),
        format_profile INTEGER NOT NULL CHECK(format_profile=1),
        small_file_threshold_bytes INTEGER NOT NULL CHECK(small_file_threshold_bytes BETWEEN 131072 AND 1048576),
        whole_file_delta_max_depth INTEGER NOT NULL CHECK(whole_file_delta_max_depth BETWEEN 0 AND 50),
        chunk_delta_max_depth INTEGER NOT NULL CHECK(chunk_delta_max_depth BETWEEN 0 AND 50),
        metadata_delta_max_depth INTEGER NOT NULL CHECK(metadata_delta_max_depth BETWEEN 0 AND 50),
        next_pack_id INTEGER NOT NULL DEFAULT 1 CHECK(next_pack_id>0),
        next_ordinal INTEGER NOT NULL DEFAULT 1 CHECK(next_ordinal BETWEEN 1 AND 4294967296),
        trace_salt BLOB NOT NULL DEFAULT (X'0000000000000000000000000000000000000000000000000000000000000000') CHECK(length(trace_salt)=32)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS object_location (
        object_id BLOB PRIMARY KEY CHECK(length(object_id)=32),
        role INTEGER NOT NULL CHECK(role BETWEEN 1 AND 13),
        canonical_length INTEGER NOT NULL CHECK(canonical_length BETWEEN 1 AND 16777216),
        pack_id INTEGER NOT NULL REFERENCES pack(pack_id),
        group_number INTEGER NOT NULL CHECK(group_number BETWEEN 0 AND 255),
        record_number INTEGER NOT NULL CHECK(record_number BETWEEN 0 AND 8190),
        ancestors BLOB CHECK(ancestors IS NULL OR length(ancestors)<=850)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS inode_value_block (
        first_ordinal INTEGER PRIMARY KEY CHECK(first_ordinal BETWEEN 1 AND 4294967295),
        last_ordinal INTEGER NOT NULL CHECK(last_ordinal BETWEEN first_ordinal AND 4294967295 AND last_ordinal-first_ordinal<255),
        body BLOB NOT NULL CHECK(length(body) BETWEEN 9 AND 4000)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS content_signature (
        slot INTEGER PRIMARY KEY CHECK(slot BETWEEN 0 AND 8191),
        stamp INTEGER NOT NULL CHECK(stamp>0 AND (stamp-1)%8192=slot),
        object_id BLOB NOT NULL REFERENCES object_location(object_id),
        signature BLOB NOT NULL CHECK(length(signature)=32)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS store_totals (
        id INTEGER PRIMARY KEY CHECK(id=1),
        logical INTEGER NOT NULL DEFAULT 0 CHECK(logical>=0),
        canonical INTEGER NOT NULL DEFAULT 0 CHECK(canonical>=0),
        stored INTEGER NOT NULL DEFAULT 0 CHECK(stored>=0),
        metadata INTEGER NOT NULL DEFAULT 0 CHECK(metadata>=0),
        init_entries INTEGER NOT NULL DEFAULT 0 CHECK(init_entries>=0),
        init_files INTEGER NOT NULL DEFAULT 0 CHECK(init_files>=0),
        init_bytes INTEGER NOT NULL DEFAULT 0 CHECK(init_bytes>=0),
        init_canonical INTEGER NOT NULL DEFAULT 0 CHECK(init_canonical>=0),
        init_stored INTEGER NOT NULL DEFAULT 0 CHECK(init_stored>=0),
        init_metadata INTEGER NOT NULL DEFAULT 0 CHECK(init_metadata>=0),
        init_millis INTEGER NOT NULL DEFAULT 0 CHECK(init_millis>=0)
    ) STRICT;
    INSERT OR IGNORE INTO store_totals(id) VALUES(1);
    CREATE TABLE IF NOT EXISTS history_meta (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        catalog_id BLOB NOT NULL CHECK (length(catalog_id) = 32),
        catalog_incarnation INTEGER NOT NULL CHECK (catalog_incarnation BETWEEN 1 AND 9223372036854775807),
        binding_key BLOB NOT NULL CHECK (length(binding_key) BETWEEN 1 AND 128),
        identity_format INTEGER NOT NULL CHECK (identity_format = 3),
        schema_version INTEGER NOT NULL CHECK(schema_version=1),
        next_history_serial INTEGER NOT NULL DEFAULT 1,
        schema_source TEXT NOT NULL,
        schema_definition TEXT NOT NULL
    ) STRICT;
    CREATE TABLE IF NOT EXISTS layer_stack (
        layer_stack_id BLOB PRIMARY KEY CHECK (length(layer_stack_id) = 17 AND substr(layer_stack_id, 1, 1) = X'31'),
        name TEXT NOT NULL
          CHECK (length(name) BETWEEN 1 AND 63)
          CHECK (name = lower(name))
          CHECK (name NOT GLOB '*[^a-z0-9._-]*')
          CHECK (substr(name, 1, 1) GLOB '[a-z0-9]')
          CHECK (substr(name, -1, 1) GLOB '[a-z0-9]'),
        scope_id BLOB NOT NULL CHECK (length(scope_id) = 32),
        profile_id BLOB NOT NULL CHECK (length(profile_id) = 32),
        head_layer_id BLOB NOT NULL CHECK (length(head_layer_id) = 33 AND substr(head_layer_id, 1, 1) = X'32'),
        FOREIGN KEY (layer_stack_id, head_layer_id) REFERENCES layer(layer_stack_id, layer_id) DEFERRABLE INITIALLY DEFERRED
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS layer (
        layer_id BLOB PRIMARY KEY CHECK (length(layer_id) = 33 AND substr(layer_id, 1, 1) = X'32'),
        layer_stack_id BLOB NOT NULL CHECK (length(layer_stack_id) = 17 AND substr(layer_stack_id, 1, 1) = X'31'),
        parent_layer_id BLOB CHECK (parent_layer_id IS NULL OR (length(parent_layer_id) = 33 AND substr(parent_layer_id, 1, 1) = X'32')),
        root_id BLOB NOT NULL CHECK (length(root_id) = 32),
        source_branch_id BLOB CHECK (source_branch_id IS NULL OR (length(source_branch_id) = 17 AND substr(source_branch_id, 1, 1) = X'11')),
        logical INTEGER NOT NULL DEFAULT 0 CHECK(logical>=0),
        overwrote BLOB NOT NULL,
        source_commit_id BLOB CHECK (source_commit_id IS NULL OR (length(source_commit_id) = 33 AND substr(source_commit_id, 1, 1) = X'12')),
        history_serial INTEGER NOT NULL DEFAULT 0,
        CHECK (
          (parent_layer_id IS NULL AND source_branch_id IS NULL AND source_commit_id IS NULL)
          OR
          (parent_layer_id IS NOT NULL AND source_branch_id IS NOT NULL AND source_commit_id IS NOT NULL)
        ),
        FOREIGN KEY (layer_stack_id) REFERENCES layer_stack(layer_stack_id) DEFERRABLE INITIALLY DEFERRED,
        FOREIGN KEY (layer_stack_id, parent_layer_id) REFERENCES layer(layer_stack_id, layer_id) DEFERRABLE INITIALLY DEFERRED,
        FOREIGN KEY (layer_stack_id, source_branch_id) REFERENCES branch(layer_stack_id, branch_id) DEFERRABLE INITIALLY DEFERRED,
        FOREIGN KEY (layer_stack_id, source_commit_id) REFERENCES \"commit\"(layer_stack_id, commit_id) DEFERRABLE INITIALLY DEFERRED
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS \"commit\" (
        commit_id BLOB PRIMARY KEY CHECK (length(commit_id) = 33 AND substr(commit_id, 1, 1) = X'12'),
        layer_stack_id BLOB NOT NULL CHECK (length(layer_stack_id) = 17 AND substr(layer_stack_id, 1, 1) = X'31'),
        root_id BLOB NOT NULL CHECK (length(root_id) = 32),
        parent_commit_id BLOB CHECK (parent_commit_id IS NULL OR (length(parent_commit_id) = 33 AND substr(parent_commit_id, 1, 1) = X'12')),
        base_layer_id BLOB NOT NULL CHECK (length(base_layer_id) = 33 AND substr(base_layer_id, 1, 1) = X'32'),
        second_parent_id BLOB CHECK (second_parent_id IS NULL OR (length(second_parent_id) = 33 AND substr(second_parent_id, 1, 1) IN (X'12', X'32'))),
        branch_id BLOB CHECK (branch_id IS NULL OR (length(branch_id) = 17 AND substr(branch_id, 1, 1) = X'11')),
        via INTEGER NOT NULL CHECK (via IN (1, 2, 3)),
        message TEXT CHECK (message IS NULL OR length(CAST(message AS BLOB)) <= 4096),
        merged_from_id BLOB CHECK (merged_from_id IS NULL OR (length(merged_from_id) = 33 AND substr(merged_from_id, 1, 1) IN (X'12',X'32'))),
        created_ms INTEGER NOT NULL,
        logical INTEGER NOT NULL DEFAULT 0 CHECK(logical>=0),
        new_canonical INTEGER NOT NULL DEFAULT 0 CHECK(new_canonical>=0),
        new_stored INTEGER NOT NULL DEFAULT 0 CHECK(new_stored>=0),
        new_metadata INTEGER NOT NULL DEFAULT 0 CHECK(new_metadata>=0),
        lww BLOB NOT NULL,
        displaced_id BLOB CHECK(displaced_id IS NULL OR length(displaced_id)=33),
        attempt BLOB CHECK(attempt IS NULL OR length(attempt)=16),
        history_serial INTEGER NOT NULL DEFAULT 0,
        caller TEXT CHECK(caller IS NULL OR length(CAST(caller AS BLOB)) BETWEEN 1 AND 255),
        FOREIGN KEY (layer_stack_id, base_layer_id) REFERENCES layer(layer_stack_id, layer_id) DEFERRABLE INITIALLY DEFERRED,
        FOREIGN KEY (layer_stack_id, parent_commit_id) REFERENCES \"commit\"(layer_stack_id, commit_id) DEFERRABLE INITIALLY DEFERRED
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS branch (
        branch_id BLOB PRIMARY KEY CHECK (length(branch_id) = 17 AND substr(branch_id, 1, 1) = X'11'),
        layer_stack_id BLOB NOT NULL CHECK (length(layer_stack_id) = 17 AND substr(layer_stack_id, 1, 1) = X'31'),
        name TEXT NOT NULL
          CHECK (length(name) BETWEEN 1 AND 63)
          CHECK (name = lower(name))
          CHECK (name NOT GLOB '*[^a-z0-9._-]*')
          CHECK (substr(name, 1, 1) GLOB '[a-z0-9]')
          CHECK (substr(name, -1, 1) GLOB '[a-z0-9]'),
        base_layer_id BLOB NOT NULL CHECK (length(base_layer_id) = 33 AND substr(base_layer_id, 1, 1) = X'32'),
        forked_from_id BLOB CHECK(forked_from_id IS NULL OR length(forked_from_id)=33),
        head_commit_id BLOB CHECK (head_commit_id IS NULL OR (length(head_commit_id) = 33 AND substr(head_commit_id, 1, 1) = X'12')),
        FOREIGN KEY (layer_stack_id) REFERENCES layer_stack(layer_stack_id) DEFERRABLE INITIALLY DEFERRED,
        FOREIGN KEY (layer_stack_id, base_layer_id) REFERENCES layer(layer_stack_id, layer_id) DEFERRABLE INITIALLY DEFERRED,
        FOREIGN KEY (layer_stack_id, head_commit_id) REFERENCES \"commit\"(layer_stack_id, commit_id) DEFERRABLE INITIALLY DEFERRED
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS scope_allocator (
        scope_id BLOB PRIMARY KEY CHECK (length(scope_id) = 32),
        highwater INTEGER NOT NULL CHECK (highwater BETWEEN 0 AND 9223372036854775807),
        authority_id BLOB NOT NULL CHECK (length(authority_id) = 32)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS binding_hint_block (
        grp INTEGER NOT NULL CHECK (grp >= 0),
        seq INTEGER NOT NULL CHECK (seq >= 1),
        body BLOB NOT NULL CHECK (length(body) BETWEEN 9 AND 4000),
        PRIMARY KEY (grp, seq)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS layer_lineage (
        layer_id BLOB PRIMARY KEY CHECK (length(layer_id) = 33 AND substr(layer_id, 1, 1) = X'32'),
        layer_stack_id BLOB NOT NULL CHECK (length(layer_stack_id) = 17),
        height INTEGER NOT NULL CHECK (height >= 0),
        overwrote_count INTEGER NOT NULL CHECK (overwrote_count >= 0)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS commit_lineage (
        commit_id BLOB PRIMARY KEY CHECK (length(commit_id) = 33 AND substr(commit_id, 1, 1) = X'12'),
        run BLOB NOT NULL CHECK (length(run) = 33),
        depth INTEGER NOT NULL CHECK (depth >= 1),
        newest INTEGER NOT NULL CHECK (newest >= 0),
        merged BLOB CHECK (merged IS NULL OR length(merged) = 33)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS absorbed (
        run BLOB NOT NULL CHECK (length(run) = 33),
        depth INTEGER NOT NULL CHECK (depth >= 1),
        height INTEGER NOT NULL CHECK (height >= 0),
        PRIMARY KEY (run, depth)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS reach (
        key BLOB NOT NULL,
        x INTEGER NOT NULL CHECK (x >= 0),
        height INTEGER NOT NULL CHECK (height >= 0),
        PRIMARY KEY (key, x)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS file_digest (
        digest BLOB NOT NULL CHECK (length(digest) = 32),
        length INTEGER NOT NULL CHECK (length >= 0),
        root BLOB NOT NULL CHECK (length(root) = 32),
        PRIMARY KEY (digest, length)
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS branch_retired (
        branch_id BLOB PRIMARY KEY CHECK (length(branch_id) = 17 AND substr(branch_id, 1, 1) = X'11'),
        removed_ms INTEGER NOT NULL CHECK (removed_ms >= 0),
        FOREIGN KEY (branch_id) REFERENCES branch(branch_id) ON DELETE CASCADE
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS layer_stack_retired (
        layer_stack_id BLOB PRIMARY KEY CHECK (length(layer_stack_id) = 17 AND substr(layer_stack_id, 1, 1) = X'31'),
        deleted_ms INTEGER NOT NULL CHECK (deleted_ms >= 0),
        FOREIGN KEY (layer_stack_id) REFERENCES layer_stack(layer_stack_id) ON DELETE CASCADE
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS path_removed (
        layer_stack_id BLOB NOT NULL CHECK (length(layer_stack_id) = 17 AND substr(layer_stack_id, 1, 1) = X'31'),
        path_key BLOB NOT NULL CHECK (length(path_key) = 32),
        path BLOB NOT NULL CHECK (length(path) BETWEEN 1 AND 4096),
        frontier_serial INTEGER NOT NULL CHECK (frontier_serial >= 0),
        removed_ms INTEGER NOT NULL CHECK (removed_ms >= 0),
        PRIMARY KEY (layer_stack_id, path_key),
        FOREIGN KEY (layer_stack_id) REFERENCES layer_stack(layer_stack_id) ON DELETE CASCADE
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS project_epoch (
        layer_stack_id BLOB PRIMARY KEY CHECK (length(layer_stack_id) = 17 AND substr(layer_stack_id, 1, 1) = X'31'),
        epoch INTEGER NOT NULL DEFAULT 0 CHECK (epoch >= 0),
        FOREIGN KEY (layer_stack_id) REFERENCES layer_stack(layer_stack_id) ON DELETE CASCADE
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS gc_intent (
        op_id BLOB PRIMARY KEY CHECK (length(op_id) = 16),
        kind TEXT NOT NULL CHECK (kind IN ('mount','init','merge','removal','compaction')),
        scope_kind TEXT NOT NULL CHECK (scope_kind IN ('store','project','branch')),
        scope_id BLOB CHECK (
          (scope_kind = 'store' AND length(scope_id) = 32)
          OR (scope_kind = 'project' AND length(scope_id) = 17 AND substr(scope_id, 1, 1) = X'31')
          OR (scope_kind = 'branch' AND length(scope_id) = 17 AND substr(scope_id, 1, 1) = X'11')
        ),
        workspace TEXT,
        sandbox TEXT,
        machine TEXT,
        project TEXT,
        branch TEXT,
        owner_runtime TEXT,
        owner_boot TEXT,
        state TEXT NOT NULL CHECK (state IN ('live','uncertain','done')),
        uncertain INTEGER NOT NULL CHECK (uncertain IN (0,1)),
        phase TEXT,
        generation INTEGER,
        artifact TEXT,
        high_water INTEGER,
        evidence TEXT,
        updated_ms INTEGER NOT NULL,
        UNIQUE (scope_kind, scope_id, owner_boot)
    ) STRICT;
    CREATE TABLE IF NOT EXISTS kept_node (
        layer_stack_id BLOB NOT NULL CHECK (length(layer_stack_id) = 17 AND substr(layer_stack_id, 1, 1) = X'31'),
        kind TEXT NOT NULL CHECK (kind IN ('commit','layer','branch','stack')),
        node_id BLOB NOT NULL,
        serial INTEGER NOT NULL DEFAULT 0 CHECK (serial >= 0),
        PRIMARY KEY (layer_stack_id, kind, node_id),
        CHECK (
          (kind = 'commit' AND length(node_id) = 33 AND substr(node_id, 1, 1) = X'12')
          OR (kind = 'layer' AND length(node_id) = 33 AND substr(node_id, 1, 1) = X'32')
          OR (kind = 'branch' AND length(node_id) = 17 AND substr(node_id, 1, 1) = X'11')
          OR (kind = 'stack' AND length(node_id) = 17 AND substr(node_id, 1, 1) = X'31')
        )
    ) STRICT, WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS cf_sync_state (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        applied_seq INTEGER NOT NULL DEFAULT 0,
        catalog_id BLOB NOT NULL CHECK (length(catalog_id) = 32),
        catalog_incarnation INTEGER NOT NULL CHECK (catalog_incarnation >= 1),
        r2_prefix TEXT NOT NULL DEFAULT ''
    ) STRICT;
";

const INDEX_AND_TRIGGER_BATCH: &str = "
    CREATE INDEX IF NOT EXISTS object_location_pack ON object_location(pack_id);
    CREATE UNIQUE INDEX IF NOT EXISTS layer_stack_names ON layer_stack(name);
    CREATE UNIQUE INDEX IF NOT EXISTS layer_identity ON layer(layer_stack_id, layer_id);
    CREATE UNIQUE INDEX IF NOT EXISTS layers_genesis ON layer(layer_stack_id) WHERE parent_layer_id IS NULL;
    CREATE UNIQUE INDEX IF NOT EXISTS layers_child ON layer(layer_stack_id, parent_layer_id) WHERE parent_layer_id IS NOT NULL;
    CREATE UNIQUE INDEX IF NOT EXISTS layers_source ON layer(source_branch_id, source_commit_id) WHERE source_branch_id IS NOT NULL;
    CREATE UNIQUE INDEX IF NOT EXISTS commit_identity ON \"commit\"(layer_stack_id, commit_id);
    CREATE UNIQUE INDEX IF NOT EXISTS commit_attempt ON \"commit\"(attempt) WHERE attempt IS NOT NULL;
    CREATE UNIQUE INDEX IF NOT EXISTS branch_identity ON branch(layer_stack_id, branch_id);
    CREATE UNIQUE INDEX IF NOT EXISTS branch_names ON branch(layer_stack_id, name);
    CREATE UNIQUE INDEX IF NOT EXISTS layer_heights ON layer_lineage(layer_stack_id, height);
    CREATE UNIQUE INDEX IF NOT EXISTS commit_runs ON commit_lineage(run, depth);
    CREATE INDEX IF NOT EXISTS run_merges ON commit_lineage(run, depth) WHERE merged IS NOT NULL;
    CREATE INDEX IF NOT EXISTS absorbed_heights ON absorbed(run, height);
    CREATE TRIGGER IF NOT EXISTS commit_logical AFTER INSERT ON \"commit\" BEGIN
        UPDATE store_totals SET logical=logical+new.logical WHERE id=1;
    END;
    CREATE TRIGGER IF NOT EXISTS layer_logical AFTER INSERT ON layer BEGIN
        UPDATE store_totals SET logical=logical+new.logical WHERE id=1;
    END;
";

/// Opens `path` under LayerFS Normal / WAL / synchronous=NORMAL (`wal_autocheckpoint=0`,
/// `busy_timeout=0`, `foreign_keys=ON`).
pub(crate) fn open_connection(path: &Path, create: bool) -> Result<Connection, BackendError> {
    let flags = if create {
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX
    };
    let conn = Connection::open_with_flags(path, flags).map_err(|_| BackendError::Rejected)?;
    conn.set_prepared_statement_cache_capacity(256);
    conn.busy_timeout(std::time::Duration::ZERO)
        .map_err(|_| BackendError::Integrity)?;
    let mode: String = conn
        .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
        .map_err(crate::backend::sqlite::session::rows::error)?;
    if !mode.eq_ignore_ascii_case("wal") {
        conn.execute_batch("PRAGMA journal_mode = WAL;")
            .map_err(crate::backend::sqlite::session::rows::error)?;
    }
    conn.execute_batch(
        "PRAGMA synchronous = NORMAL;
         PRAGMA wal_autocheckpoint = 0;
         PRAGMA foreign_keys = ON;
         PRAGMA temp_store = MEMORY;",
    )
    .map_err(crate::backend::sqlite::session::rows::error)?;
    Ok(conn)
}

/// Opens an existing WAL `catalog.sqlite` read-only (`query_only=ON`,
/// `busy_timeout=0`, `temp_store=MEMORY`) so reader connections never take
/// exclusive WAL-teardown locks on close.
pub(crate) fn open_reader_connection(path: &Path) -> Result<Connection, BackendError> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| BackendError::Rejected)?;
    conn.set_prepared_statement_cache_capacity(256);
    conn.busy_timeout(std::time::Duration::ZERO)
        .map_err(|_| BackendError::Integrity)?;
    conn.execute_batch(
        "PRAGMA query_only = ON;
         PRAGMA temp_store = MEMORY;",
    )
    .map_err(crate::backend::sqlite::session::rows::error)?;
    // Touch cf_sync_state eagerly so SQLite maps the WAL-index (-shm) while
    // the caller still holds the rehydrate lock / writer handle.
    let _: Option<i64> = conn
        .query_row(
            "SELECT applied_seq FROM cf_sync_state WHERE id = 1",
            [],
            |r| r.get(0),
        )
        .optional()
        .map_err(crate::backend::sqlite::session::rows::error)?;
    Ok(conn)
}

/// Opens an existing `catalog.sqlite` purely read-only to inspect `cf_sync_state`
/// without taking any write/schema lock (`busy_timeout=0`).
pub(crate) fn open_readonly_probe(path: &Path) -> Result<Connection, BackendError> {
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|_| BackendError::Stale)?;
    conn.busy_timeout(std::time::Duration::ZERO)
        .map_err(|_| BackendError::Integrity)?;
    conn.execute_batch("PRAGMA query_only = ON;")
        .map_err(crate::backend::sqlite::session::rows::error)?;
    Ok(conn)
}

/// Opens an exclusive staging SQLite file (`journal_mode=MEMORY`, `synchronous=OFF`,
/// `locking_mode=EXCLUSIVE`, `foreign_keys=OFF`) for fast atomic cold rehydration
/// before renaming over `catalog.sqlite`.
pub(crate) fn open_staging_connection(path: &Path) -> Result<Connection, BackendError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags).map_err(|_| BackendError::Rejected)?;
    conn.set_prepared_statement_cache_capacity(256);
    conn.busy_timeout(std::time::Duration::ZERO)
        .map_err(|_| BackendError::Integrity)?;
    conn.execute_batch(
        "PRAGMA journal_mode = MEMORY;
         PRAGMA synchronous = OFF;
         PRAGMA locking_mode = EXCLUSIVE;
         PRAGMA temp_store = MEMORY;
         PRAGMA foreign_keys = OFF;",
    )
    .map_err(crate::backend::sqlite::session::rows::error)?;
    Ok(conn)
}

pub(crate) fn ensure_tables_only(conn: &Connection) -> Result<(), BackendError> {
    conn.execute_batch(TABLE_SCHEMA_BATCH)
        .map_err(crate::backend::sqlite::session::rows::error)
}

pub(crate) fn ensure_indexes_and_triggers(conn: &Connection) -> Result<(), BackendError> {
    conn.execute_batch(INDEX_AND_TRIGGER_BATCH)
        .map_err(crate::backend::sqlite::session::rows::error)
}

pub(crate) fn ensure_schema(conn: &Connection) -> Result<(), BackendError> {
    ensure_tables_only(conn)?;
    ensure_indexes_and_triggers(conn)
}

pub(crate) fn verify_staging_foreign_keys(conn: &Connection) -> Result<(), BackendError> {
    let fk_bad: Option<String> = conn
        .query_row("PRAGMA foreign_key_check", [], |r| r.get(0))
        .optional()
        .map_err(crate::backend::sqlite::session::rows::error)?;
    if fk_bad.is_some() {
        return Err(BackendError::Integrity);
    }
    Ok(())
}

/// Switches a closed-ready staging DB into WAL mode, truncates any staging WAL,
/// and closes it cleanly so `fs::rename` installs a self-contained WAL DB.
pub(crate) fn seal_staging_as_wal(conn: Connection) -> Result<(), BackendError> {
    conn.execute_batch(
        "PRAGMA locking_mode = NORMAL;
         PRAGMA synchronous = NORMAL;
         PRAGMA journal_mode = WAL;
         PRAGMA wal_checkpoint(TRUNCATE);",
    )
    .map_err(crate::backend::sqlite::session::rows::error)?;
    conn.close()
        .map_err(|(_, e)| crate::backend::sqlite::session::rows::error(e))
}

fn sidecar_exists(db_path: &Path) -> Result<bool, BackendError> {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = db_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        match std::fs::symlink_metadata(sidecar) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => return Ok(true),
            Err(_) => return Err(BackendError::Rejected),
        }
    }
    Ok(false)
}

/// Checkpoints and switches an existing catalog DB out of WAL mode via SQLite
/// (`PRAGMA wal_checkpoint(TRUNCATE)` + `PRAGMA journal_mode = DELETE`),
/// refusing replacement with `BackendError::Busy` if another handle keeps the
/// WAL busy or leaves `-wal`/`-shm`/`-journal` sidecars on disk.
pub(crate) fn prepare_existing_catalog_for_replace(db_path: &Path) -> Result<(), BackendError> {
    if !db_path.exists() {
        if sidecar_exists(db_path)? {
            return Err(BackendError::Busy);
        }
        return Ok(());
    }
    let conn = match open_connection(db_path, false) {
        Ok(c) => c,
        Err(BackendError::Busy) => return Err(BackendError::Busy),
        Err(_) => {
            if sidecar_exists(db_path)? {
                return Err(BackendError::Busy);
            }
            return Ok(());
        }
    };
    let (busy, _, _): (i64, i64, i64) = conn
        .query_row("PRAGMA wal_checkpoint(TRUNCATE);", [], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?))
        })
        .map_err(crate::backend::sqlite::session::rows::error)?;
    if busy != 0 {
        let _ = conn.close();
        return Err(BackendError::Busy);
    }
    if let Err(e) = conn.execute_batch("PRAGMA journal_mode = DELETE;") {
        let mapped = crate::backend::sqlite::session::rows::error(e);
        let _ = conn.close();
        return Err(mapped);
    }
    conn.close()
        .map_err(|(_, e)| crate::backend::sqlite::session::rows::error(e))?;
    if sidecar_exists(db_path)? {
        return Err(BackendError::Busy);
    }
    Ok(())
}
