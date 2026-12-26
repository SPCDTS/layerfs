import { StoreHttpError, toBytes } from "./types";

export const SCHEMA_VERSION = 1;
export const SERVER_VERSION = "layerfs-cf/1";
export const MAX_BOUND_PARAMS = 90;
export const DEFAULT_LANE_TTL_MS = 120_000;
export const DEFAULT_LEASE_TTL_MS = 300_000;
export const DEFAULT_GC_GRACE_MS = 86_400_000;
export const MAX_PUBLICATION_ROWS = 1024;
export const MAX_PUBLICATION_BYTES = 4 * 1024 * 1024 - 1;

const SCHEMA_STATEMENTS: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS pack (
    pack_id INTEGER PRIMARY KEY CHECK(pack_id>0),
    domain INTEGER NOT NULL CHECK(domain IN(0,1)),
    digest BLOB NOT NULL CHECK(length(digest)=32),
    length INTEGER NOT NULL CHECK(length BETWEEN 32 AND 16781312),
    directory BLOB NOT NULL CHECK(length(directory) BETWEEN 24 AND length),
    published_seq INTEGER NOT NULL DEFAULT 0,
    CHECK(domain=1 OR length<=262144)
  ) STRICT`,
  `CREATE TRIGGER IF NOT EXISTS pack_immutable_update BEFORE UPDATE ON pack BEGIN
    SELECT RAISE(ABORT,'published pack immutable');
  END`,
  `CREATE TRIGGER IF NOT EXISTS pack_immutable_delete BEFORE DELETE ON pack BEGIN
    SELECT RAISE(ABORT,'published pack immutable');
  END`,
  `CREATE INDEX IF NOT EXISTS pack_digest ON pack(digest)`,
  `CREATE TABLE IF NOT EXISTS store_policy (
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
  ) STRICT`,
  `CREATE TABLE IF NOT EXISTS object_location (
    object_id BLOB PRIMARY KEY CHECK(length(object_id)=32),
    role INTEGER NOT NULL CHECK(role BETWEEN 1 AND 13),
    canonical_length INTEGER NOT NULL CHECK(canonical_length BETWEEN 1 AND 16777216),
    pack_id INTEGER NOT NULL REFERENCES pack(pack_id),
    group_number INTEGER NOT NULL CHECK(group_number BETWEEN 0 AND 255),
    record_number INTEGER NOT NULL CHECK(record_number BETWEEN 0 AND 8190),
    ancestors BLOB CHECK(ancestors IS NULL OR length(ancestors)<=850),
    published_seq INTEGER NOT NULL DEFAULT 0
  ) STRICT, WITHOUT ROWID`,
  `CREATE INDEX IF NOT EXISTS object_location_pack ON object_location(pack_id)`,
  `CREATE TABLE IF NOT EXISTS inode_value_block (
    first_ordinal INTEGER PRIMARY KEY CHECK(first_ordinal BETWEEN 1 AND 4294967295),
    last_ordinal INTEGER NOT NULL CHECK(last_ordinal BETWEEN first_ordinal AND 4294967295 AND last_ordinal-first_ordinal<255),
    body BLOB NOT NULL CHECK(length(body) BETWEEN 9 AND 4000),
    published_seq INTEGER NOT NULL DEFAULT 0
  ) STRICT`,
  `CREATE TABLE IF NOT EXISTS content_signature (
    slot INTEGER PRIMARY KEY CHECK(slot BETWEEN 0 AND 8191),
    stamp INTEGER NOT NULL CHECK(stamp>0 AND (stamp-1)%8192=slot),
    object_id BLOB NOT NULL REFERENCES object_location(object_id),
    signature BLOB NOT NULL CHECK(length(signature)=32)
  ) STRICT`,
  `CREATE TABLE IF NOT EXISTS store_totals (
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
  ) STRICT`,
  `INSERT OR IGNORE INTO store_totals(id) VALUES(1)`,
  `CREATE TABLE IF NOT EXISTS history_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    catalog_id BLOB NOT NULL CHECK (length(catalog_id) = 32),
    catalog_incarnation INTEGER NOT NULL CHECK (catalog_incarnation BETWEEN 1 AND 9223372036854775807),
    binding_key BLOB NOT NULL CHECK (length(binding_key) BETWEEN 1 AND 128),
    identity_format INTEGER NOT NULL CHECK (identity_format = 3),
    schema_version INTEGER NOT NULL CHECK(schema_version=1),
    next_history_serial INTEGER NOT NULL DEFAULT 1,
    schema_source TEXT NOT NULL,
    schema_definition TEXT NOT NULL
  ) STRICT`,
  `CREATE TABLE IF NOT EXISTS layer_stack (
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
  ) STRICT, WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS layer (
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
    FOREIGN KEY (layer_stack_id, source_commit_id) REFERENCES "commit"(layer_stack_id, commit_id) DEFERRABLE INITIALLY DEFERRED
  ) STRICT, WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS "commit" (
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
    FOREIGN KEY (layer_stack_id, parent_commit_id) REFERENCES "commit"(layer_stack_id, commit_id) DEFERRABLE INITIALLY DEFERRED
  ) STRICT, WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS branch (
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
    FOREIGN KEY (layer_stack_id, head_commit_id) REFERENCES "commit"(layer_stack_id, commit_id) DEFERRABLE INITIALLY DEFERRED
  ) STRICT, WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS scope_allocator (
    scope_id BLOB PRIMARY KEY CHECK (length(scope_id) = 32),
    highwater INTEGER NOT NULL CHECK (highwater BETWEEN 0 AND 9223372036854775807),
    authority_id BLOB NOT NULL CHECK (length(authority_id) = 32)
  ) STRICT, WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS binding_hint_block (
    grp INTEGER NOT NULL CHECK (grp >= 0),
    seq INTEGER NOT NULL CHECK (seq >= 1),
    body BLOB NOT NULL CHECK (length(body) BETWEEN 9 AND 4000),
    PRIMARY KEY (grp, seq)
  ) STRICT`,
  `CREATE UNIQUE INDEX IF NOT EXISTS layer_stack_names ON layer_stack(name)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS layer_identity ON layer(layer_stack_id, layer_id)`,
  `CREATE INDEX IF NOT EXISTS layer_history_serial ON layer(history_serial, layer_id)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS layers_genesis ON layer(layer_stack_id) WHERE parent_layer_id IS NULL`,
  `CREATE UNIQUE INDEX IF NOT EXISTS layers_child ON layer(layer_stack_id, parent_layer_id) WHERE parent_layer_id IS NOT NULL`,
  `CREATE UNIQUE INDEX IF NOT EXISTS layers_source ON layer(source_branch_id, source_commit_id) WHERE source_branch_id IS NOT NULL`,
  `CREATE UNIQUE INDEX IF NOT EXISTS commit_identity ON "commit"(layer_stack_id, commit_id)`,
  `CREATE INDEX IF NOT EXISTS commit_history_serial ON "commit"(history_serial, commit_id)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS commit_attempt ON "commit"(attempt) WHERE attempt IS NOT NULL`,
  `CREATE UNIQUE INDEX IF NOT EXISTS branch_identity ON branch(layer_stack_id, branch_id)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS branch_names ON branch(layer_stack_id, name)`,
  `CREATE TRIGGER IF NOT EXISTS commit_logical AFTER INSERT ON "commit" BEGIN
    UPDATE store_totals SET logical=logical+new.logical WHERE id=1;
  END`,
  `CREATE TRIGGER IF NOT EXISTS layer_logical AFTER INSERT ON layer BEGIN
    UPDATE store_totals SET logical=logical+new.logical WHERE id=1;
  END`,
  `CREATE TABLE IF NOT EXISTS layer_lineage (
    layer_id BLOB PRIMARY KEY CHECK (length(layer_id) = 33 AND substr(layer_id, 1, 1) = X'32'),
    layer_stack_id BLOB NOT NULL CHECK (length(layer_stack_id) = 17),
    height INTEGER NOT NULL CHECK (height >= 0),
    overwrote_count INTEGER NOT NULL CHECK (overwrote_count >= 0)
  ) STRICT, WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS commit_lineage (
    commit_id BLOB PRIMARY KEY CHECK (length(commit_id) = 33 AND substr(commit_id, 1, 1) = X'12'),
    run BLOB NOT NULL CHECK (length(run) = 33),
    depth INTEGER NOT NULL CHECK (depth >= 1),
    newest INTEGER NOT NULL CHECK (newest >= 0),
    merged BLOB CHECK (merged IS NULL OR length(merged) = 33)
  ) STRICT, WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS absorbed (
    run BLOB NOT NULL CHECK (length(run) = 33),
    depth INTEGER NOT NULL CHECK (depth >= 1),
    height INTEGER NOT NULL CHECK (height >= 0),
    PRIMARY KEY (run, depth)
  ) STRICT, WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS reach (
    key BLOB NOT NULL,
    x INTEGER NOT NULL CHECK (x >= 0),
    height INTEGER NOT NULL CHECK (height >= 0),
    PRIMARY KEY (key, x)
  ) STRICT, WITHOUT ROWID`,
  `CREATE UNIQUE INDEX IF NOT EXISTS layer_heights ON layer_lineage(layer_stack_id, height)`,
  `CREATE UNIQUE INDEX IF NOT EXISTS commit_runs ON commit_lineage(run, depth)`,
  `CREATE INDEX IF NOT EXISTS run_merges ON commit_lineage(run, depth) WHERE merged IS NOT NULL`,
  `CREATE INDEX IF NOT EXISTS absorbed_heights ON absorbed(run, height)`,
  `CREATE TABLE IF NOT EXISTS file_digest (
    digest BLOB NOT NULL CHECK (length(digest) = 32),
    length INTEGER NOT NULL CHECK (length >= 0),
    root BLOB NOT NULL CHECK (length(root) = 32),
    PRIMARY KEY (digest, length)
  ) STRICT, WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS branch_retired (
    branch_id BLOB PRIMARY KEY CHECK (length(branch_id) = 17 AND substr(branch_id, 1, 1) = X'11'),
    removed_ms INTEGER NOT NULL CHECK (removed_ms >= 0),
    FOREIGN KEY (branch_id) REFERENCES branch(branch_id) ON DELETE CASCADE
  ) STRICT, WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS layer_stack_retired (
    layer_stack_id BLOB PRIMARY KEY CHECK (length(layer_stack_id) = 17 AND substr(layer_stack_id, 1, 1) = X'31'),
    deleted_ms INTEGER NOT NULL CHECK (deleted_ms >= 0),
    FOREIGN KEY (layer_stack_id) REFERENCES layer_stack(layer_stack_id) ON DELETE CASCADE
  ) STRICT, WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS path_removed (
    layer_stack_id BLOB NOT NULL CHECK (length(layer_stack_id) = 17 AND substr(layer_stack_id, 1, 1) = X'31'),
    path_key BLOB NOT NULL CHECK (length(path_key) = 32),
    path BLOB NOT NULL CHECK (length(path) BETWEEN 1 AND 4096),
    frontier_serial INTEGER NOT NULL CHECK (frontier_serial >= 0),
    removed_ms INTEGER NOT NULL CHECK (removed_ms >= 0),
    PRIMARY KEY (layer_stack_id, path_key),
    FOREIGN KEY (layer_stack_id) REFERENCES layer_stack(layer_stack_id) ON DELETE CASCADE
  ) STRICT, WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS project_epoch (
    layer_stack_id BLOB PRIMARY KEY CHECK (length(layer_stack_id) = 17 AND substr(layer_stack_id, 1, 1) = X'31'),
    epoch INTEGER NOT NULL DEFAULT 0 CHECK (epoch >= 0),
    FOREIGN KEY (layer_stack_id) REFERENCES layer_stack(layer_stack_id) ON DELETE CASCADE
  ) STRICT, WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS gc_intent (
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
  ) STRICT`,
  `CREATE TABLE IF NOT EXISTS gc_op (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    generation INTEGER NOT NULL,
    phase TEXT NOT NULL,
    scratch_schema TEXT,
    mark_serial INTEGER,
    mark_pack_id INTEGER,
    mark_digest BLOB,
    mark_totals BLOB,
    mark_stamp INTEGER,
    started_ms INTEGER NOT NULL,
    dead_canonical INTEGER NOT NULL DEFAULT 0,
    dead_stored INTEGER NOT NULL DEFAULT 0,
    dead_metadata INTEGER NOT NULL DEFAULT 0,
    dead_logical INTEGER NOT NULL DEFAULT 0,
    totals_applied INTEGER NOT NULL DEFAULT 0,
    artifact TEXT,
    pid INTEGER,
    backend_start TEXT,
    usename TEXT,
    incarnation INTEGER
  ) STRICT`,
  `CREATE TABLE IF NOT EXISTS gc_dead (
    kind TEXT NOT NULL,
    id BLOB NOT NULL,
    PRIMARY KEY (kind, id)
  ) STRICT, WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS kept_node (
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
  ) STRICT, WITHOUT ROWID`,
  `CREATE TABLE IF NOT EXISTS cf_store_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    schema_version INTEGER NOT NULL CHECK (schema_version = 1),
    r2_prefix TEXT NOT NULL DEFAULT '',
    head_seq INTEGER NOT NULL DEFAULT 0,
    snapshot_seq INTEGER NOT NULL DEFAULT 0,
    snapshot_key TEXT,
    compacted_seq INTEGER NOT NULL DEFAULT 0
  ) STRICT`,
  `CREATE TABLE IF NOT EXISTS change_log (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    payload BLOB NOT NULL,
    created_ms INTEGER NOT NULL
  ) STRICT`,
  `CREATE TABLE IF NOT EXISTS publish_lane_lock (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    owner_token TEXT NOT NULL,
    holder_nonce BLOB NOT NULL,
    expires_ms INTEGER NOT NULL
  ) STRICT`,
  `CREATE TABLE IF NOT EXISTS mount_lease (
    lease_id TEXT PRIMARY KEY,
    machine TEXT NOT NULL,
    holder TEXT NOT NULL,
    expires_ms INTEGER NOT NULL,
    pinned_roots BLOB NOT NULL
  ) STRICT`,
  `CREATE TABLE IF NOT EXISTS pack_gc (
    pack_id INTEGER PRIMARY KEY,
    digest BLOB NOT NULL,
    deleted_at_ms INTEGER,
    grace_until_ms INTEGER
  ) STRICT`,
  `CREATE TABLE IF NOT EXISTS gc_run (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    state TEXT NOT NULL,
    mark_cursor TEXT,
    started_ms INTEGER,
    updated_ms INTEGER,
    swept_packs INTEGER NOT NULL DEFAULT 0,
    orphan_swept INTEGER NOT NULL DEFAULT 0,
    last_error TEXT
  ) STRICT`,
  `CREATE TABLE IF NOT EXISTS gc_mark_queue (
    object_id BLOB PRIMARY KEY CHECK (length(object_id) = 32),
    state INTEGER NOT NULL CHECK (state IN (0, 1))
  ) STRICT, WITHOUT ROWID`,
  `CREATE INDEX IF NOT EXISTS kept_node_kind_node ON kept_node(kind, node_id)`,
  `CREATE INDEX IF NOT EXISTS gc_intent_active ON gc_intent(scope_kind, scope_id) WHERE state <> 'done'`,
  `CREATE INDEX IF NOT EXISTS gc_intent_machine_active ON gc_intent(machine) WHERE state <> 'done'`,
  `CREATE INDEX IF NOT EXISTS gc_intent_done_scope ON gc_intent(scope_kind, scope_id, updated_ms DESC, op_id DESC) WHERE state = 'done'`,
  `CREATE INDEX IF NOT EXISTS mount_lease_expires ON mount_lease(expires_ms)`,
  `CREATE INDEX IF NOT EXISTS pack_gc_pending ON pack_gc(pack_id, grace_until_ms) WHERE deleted_at_ms IS NULL`,
  `CREATE INDEX IF NOT EXISTS gc_mark_queue_pending ON gc_mark_queue(object_id) WHERE state = 0`,
];

const PUBLISHED_SEQ_TABLES: readonly string[] = [
  "pack",
  "object_location",
  "inode_value_block",
];

function hasTableColumn(sql: SqlStorage, table: string, column: string): boolean {
  return sql
    .exec<{ name: string }>(`PRAGMA table_info(${table})`)
    .toArray()
    .some((row) => row.name === column);
}

export function ensureSchema(sql: SqlStorage): void {
  sql.exec("PRAGMA foreign_keys = ON;");
  for (const stmt of SCHEMA_STATEMENTS) {
    sql.exec(stmt);
  }
  for (const table of PUBLISHED_SEQ_TABLES) {
    if (!hasTableColumn(sql, table, "published_seq")) {
      sql.exec(`ALTER TABLE ${table} ADD COLUMN published_seq INTEGER NOT NULL DEFAULT 0`);
    }
  }
}

export function insertRowsChunked<T>(
  sql: SqlStorage,
  insertPrefix: string,
  colsPerRow: number,
  rows: readonly T[],
  mapRow: (row: T) => SqlStorageValue[],
  suffix = "",
): void {
  if (rows.length === 0) {
    return;
  }
  const rowsPerChunk = Math.max(1, Math.floor(MAX_BOUND_PARAMS / colsPerRow));
  const placeholder = `(${Array.from({ length: colsPerRow }, () => "?").join(",")})`;
  for (let start = 0; start < rows.length; start += rowsPerChunk) {
    const slice = rows.slice(start, start + rowsPerChunk);
    const params: SqlStorageValue[] = [];
    const tuples: string[] = [];
    for (const item of slice) {
      const vals = mapRow(item);
      if (vals.length !== colsPerRow) {
        throw new StoreHttpError(500, "integrity", "chunked insert column count mismatch");
      }
      params.push(...vals);
      tuples.push(placeholder);
    }
    const query = `${insertPrefix} VALUES ${tuples.join(",")}${suffix ? ` ${suffix}` : ""}`;
    sql.exec(query, ...params);
  }
}

export function selectByKeysChunked<K extends SqlStorageValue, R extends Record<string, SqlStorageValue>>(
  sql: SqlStorage,
  buildSql: (placeholders: string) => string,
  keys: readonly K[],
  extraParams: readonly SqlStorageValue[] = [],
): R[] {
  if (keys.length === 0) {
    return [];
  }
  const chunkCap = Math.max(1, MAX_BOUND_PARAMS - extraParams.length);
  const out: R[] = [];
  for (let start = 0; start < keys.length; start += chunkCap) {
    const slice = keys.slice(start, start + chunkCap);
    const placeholders = slice.map(() => "?").join(",");
    const rows = sql.exec<R>(buildSql(placeholders), ...slice, ...extraParams).toArray();
    for (const row of rows) {
      out.push(row);
    }
  }
  return out;
}

export interface CfStoreMeta {
  schema_version: number;
  r2_prefix: string;
  head_seq: number;
  snapshot_seq: number;
  snapshot_key: string | null;
  compacted_seq: number;
}

export interface HistoryMetaRow {
  catalog_id: Uint8Array;
  catalog_incarnation: number;
  binding_key: Uint8Array;
  identity_format: number;
  schema_version: number;
  next_history_serial: number;
  schema_source: string;
  schema_definition: string;
}

export interface StorePolicyRow {
  schema_version: number;
  format_profile: number;
  small_file_threshold_bytes: number;
  whole_file_delta_max_depth: number;
  chunk_delta_max_depth: number;
  metadata_delta_max_depth: number;
  next_pack_id: number;
  next_ordinal: number;
  trace_salt: Uint8Array;
}

export function getCfStoreMeta(sql: SqlStorage): CfStoreMeta | null {
  const rows = sql
    .exec<{
      schema_version: number;
      r2_prefix: string;
      head_seq: number;
      snapshot_seq: number;
      snapshot_key: string | null;
      compacted_seq: number;
    }>(
      "SELECT schema_version, r2_prefix, head_seq, snapshot_seq, snapshot_key, compacted_seq FROM cf_store_meta WHERE id = 1",
    )
    .toArray();
  return rows.length > 0 ? rows[0] : null;
}

export function getHistoryMeta(sql: SqlStorage): HistoryMetaRow | null {
  const rows = sql
    .exec<{
      catalog_id: ArrayBuffer;
      catalog_incarnation: number;
      binding_key: ArrayBuffer;
      identity_format: number;
      schema_version: number;
      next_history_serial: number;
      schema_source: string;
      schema_definition: string;
    }>(
      "SELECT catalog_id, catalog_incarnation, binding_key, identity_format, schema_version, next_history_serial, schema_source, schema_definition FROM history_meta WHERE id = 1",
    )
    .toArray();
  if (rows.length === 0) {
    return null;
  }
  const r = rows[0];
  return {
    catalog_id: toBytes(r.catalog_id),
    catalog_incarnation: r.catalog_incarnation,
    binding_key: toBytes(r.binding_key),
    identity_format: r.identity_format,
    schema_version: r.schema_version,
    next_history_serial: r.next_history_serial,
    schema_source: r.schema_source,
    schema_definition: r.schema_definition,
  };
}

export function getStorePolicy(sql: SqlStorage): StorePolicyRow | null {
  const rows = sql
    .exec<{
      schema_version: number;
      format_profile: number;
      small_file_threshold_bytes: number;
      whole_file_delta_max_depth: number;
      chunk_delta_max_depth: number;
      metadata_delta_max_depth: number;
      next_pack_id: number;
      next_ordinal: number;
      trace_salt: ArrayBuffer;
    }>(
      "SELECT schema_version, format_profile, small_file_threshold_bytes, whole_file_delta_max_depth, chunk_delta_max_depth, metadata_delta_max_depth, next_pack_id, next_ordinal, trace_salt FROM store_policy WHERE id = 1",
    )
    .toArray();
  if (rows.length === 0) {
    return null;
  }
  const r = rows[0];
  return {
    schema_version: r.schema_version,
    format_profile: r.format_profile,
    small_file_threshold_bytes: r.small_file_threshold_bytes,
    whole_file_delta_max_depth: r.whole_file_delta_max_depth,
    chunk_delta_max_depth: r.chunk_delta_max_depth,
    metadata_delta_max_depth: r.metadata_delta_max_depth,
    next_pack_id: r.next_pack_id,
    next_ordinal: r.next_ordinal,
    trace_salt: toBytes(r.trace_salt),
  };
}

export function getStoreMetaPair(sql: SqlStorage): {
  cfMeta: CfStoreMeta;
  historyMeta: HistoryMetaRow;
} | null {
  const rows = sql
    .exec<{
      schema_version: number;
      r2_prefix: string;
      head_seq: number;
      snapshot_seq: number;
      snapshot_key: string | null;
      compacted_seq: number;
      catalog_id: ArrayBuffer;
      catalog_incarnation: number;
      binding_key: ArrayBuffer;
      identity_format: number;
      hist_schema_version: number;
      next_history_serial: number;
      schema_source: string;
      schema_definition: string;
    }>(
      `SELECT c.schema_version, c.r2_prefix, c.head_seq, c.snapshot_seq, c.snapshot_key, c.compacted_seq,
              h.catalog_id, h.catalog_incarnation, h.binding_key, h.identity_format,
              h.schema_version AS hist_schema_version, h.next_history_serial, h.schema_source, h.schema_definition
       FROM cf_store_meta c
       JOIN history_meta h ON h.id = 1
       WHERE c.id = 1`,
    )
    .toArray();
  if (rows.length === 0) {
    return null;
  }
  const r = rows[0];
  return {
    cfMeta: {
      schema_version: r.schema_version,
      r2_prefix: r.r2_prefix,
      head_seq: r.head_seq,
      snapshot_seq: r.snapshot_seq,
      snapshot_key: r.snapshot_key,
      compacted_seq: r.compacted_seq,
    },
    historyMeta: {
      catalog_id: toBytes(r.catalog_id),
      catalog_incarnation: r.catalog_incarnation,
      binding_key: toBytes(r.binding_key),
      identity_format: r.identity_format,
      schema_version: r.hist_schema_version,
      next_history_serial: r.next_history_serial,
      schema_source: r.schema_source,
      schema_definition: r.schema_definition,
    },
  };
}

export function requireInitialized(sql: SqlStorage): {
  cfMeta: CfStoreMeta;
  historyMeta: HistoryMetaRow;
  policy: StorePolicyRow;
} {
  const rows = sql
    .exec<{
      schema_version: number;
      r2_prefix: string;
      head_seq: number;
      snapshot_seq: number;
      snapshot_key: string | null;
      compacted_seq: number;
      catalog_id: ArrayBuffer;
      catalog_incarnation: number;
      binding_key: ArrayBuffer;
      identity_format: number;
      hist_schema_version: number;
      next_history_serial: number;
      schema_source: string;
      schema_definition: string;
      pol_schema_version: number;
      format_profile: number;
      small_file_threshold_bytes: number;
      whole_file_delta_max_depth: number;
      chunk_delta_max_depth: number;
      metadata_delta_max_depth: number;
      next_pack_id: number;
      next_ordinal: number;
      trace_salt: ArrayBuffer;
    }>(
      `SELECT c.schema_version, c.r2_prefix, c.head_seq, c.snapshot_seq, c.snapshot_key, c.compacted_seq,
              h.catalog_id, h.catalog_incarnation, h.binding_key, h.identity_format,
              h.schema_version AS hist_schema_version, h.next_history_serial, h.schema_source, h.schema_definition,
              p.schema_version AS pol_schema_version, p.format_profile, p.small_file_threshold_bytes,
              p.whole_file_delta_max_depth, p.chunk_delta_max_depth, p.metadata_delta_max_depth,
              p.next_pack_id, p.next_ordinal, p.trace_salt
       FROM cf_store_meta c
       JOIN history_meta h ON h.id = 1
       JOIN store_policy p ON p.id = 1
       WHERE c.id = 1`,
    )
    .toArray();
  if (rows.length === 0) {
    throw new StoreHttpError(404, "not_found", "store is not initialized", {
      uninitialized: true,
    });
  }
  const r = rows[0];
  return {
    cfMeta: {
      schema_version: r.schema_version,
      r2_prefix: r.r2_prefix,
      head_seq: r.head_seq,
      snapshot_seq: r.snapshot_seq,
      snapshot_key: r.snapshot_key,
      compacted_seq: r.compacted_seq,
    },
    historyMeta: {
      catalog_id: toBytes(r.catalog_id),
      catalog_incarnation: r.catalog_incarnation,
      binding_key: toBytes(r.binding_key),
      identity_format: r.identity_format,
      schema_version: r.hist_schema_version,
      next_history_serial: r.next_history_serial,
      schema_source: r.schema_source,
      schema_definition: r.schema_definition,
    },
    policy: {
      schema_version: r.pol_schema_version,
      format_profile: r.format_profile,
      small_file_threshold_bytes: r.small_file_threshold_bytes,
      whole_file_delta_max_depth: r.whole_file_delta_max_depth,
      chunk_delta_max_depth: r.chunk_delta_max_depth,
      metadata_delta_max_depth: r.metadata_delta_max_depth,
      next_pack_id: r.next_pack_id,
      next_ordinal: r.next_ordinal,
      trace_salt: toBytes(r.trace_salt),
    },
  };
}

export function normalizeR2Prefix(raw: string | undefined | null): string {
  if (!raw) {
    return "";
  }
  const trimmed = raw.replace(/^\/+/, "").replace(/\/+$/, "");
  return trimmed.length === 0 ? "" : `${trimmed}/`;
}
