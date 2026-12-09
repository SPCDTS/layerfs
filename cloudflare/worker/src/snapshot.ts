import { compactChangeLog } from "./changelog";
import { getCfStoreMeta, requireInitialized } from "./schema";
import { bytesToB64, bytesToHex, StoreHttpError, toBytes, toOptBytes } from "./types";

const TEXT_ENCODER = new TextEncoder();

interface TableDumpSpec {
  table: string;
  query: string;
  mapRow: (row: Record<string, SqlStorageValue>) => Record<string, unknown>;
}

function hexOrNull(v: SqlStorageValue): string | null {
  const b = toOptBytes(v);
  return b ? bytesToHex(b) : null;
}

function b64OrNull(v: SqlStorageValue): string | null {
  const b = toOptBytes(v);
  return b ? bytesToB64(b) : null;
}

const SNAPSHOT_TABLES: readonly TableDumpSpec[] = [
  {
    table: "store_policy",
    query:
      "SELECT id, schema_version, format_profile, small_file_threshold_bytes, whole_file_delta_max_depth, chunk_delta_max_depth, metadata_delta_max_depth, next_pack_id, next_ordinal, trace_salt FROM store_policy",
    mapRow: (r) => ({
      id: r.id,
      schema_version: r.schema_version,
      format_profile: r.format_profile,
      small_file_threshold_bytes: r.small_file_threshold_bytes,
      whole_file_delta_max_depth: r.whole_file_delta_max_depth,
      chunk_delta_max_depth: r.chunk_delta_max_depth,
      metadata_delta_max_depth: r.metadata_delta_max_depth,
      next_pack_id: r.next_pack_id,
      next_ordinal: r.next_ordinal,
      trace_salt: bytesToHex(toBytes(r.trace_salt)),
    }),
  },
  {
    table: "store_totals",
    query:
      "SELECT id, logical, canonical, stored, metadata, init_entries, init_files, init_bytes, init_canonical, init_stored, init_metadata, init_millis FROM store_totals",
    mapRow: (r) => ({ ...r }),
  },
  {
    table: "history_meta",
    query:
      "SELECT id, catalog_id, catalog_incarnation, binding_key, identity_format, schema_version, next_history_serial, schema_source, schema_definition FROM history_meta",
    mapRow: (r) => ({
      id: r.id,
      catalog_id: bytesToHex(toBytes(r.catalog_id)),
      catalog_incarnation: r.catalog_incarnation,
      binding_key: bytesToHex(toBytes(r.binding_key)),
      identity_format: r.identity_format,
      schema_version: r.schema_version,
      next_history_serial: r.next_history_serial,
      schema_source: r.schema_source,
      schema_definition: r.schema_definition,
    }),
  },
  {
    table: "pack",
    query: "SELECT pack_id, domain, digest, length, directory FROM pack ORDER BY pack_id",
    mapRow: (r) => ({
      pack_id: r.pack_id,
      domain: r.domain,
      digest: bytesToHex(toBytes(r.digest)),
      length: r.length,
      directory_b64: bytesToB64(toBytes(r.directory)),
    }),
  },
  {
    table: "object_location",
    query:
      "SELECT object_id, role, canonical_length, pack_id, group_number, record_number, ancestors FROM object_location ORDER BY object_id",
    mapRow: (r) => ({
      object_id: bytesToHex(toBytes(r.object_id)),
      role: r.role,
      canonical_length: r.canonical_length,
      pack_id: r.pack_id,
      group_number: r.group_number,
      record_number: r.record_number,
      ancestors_b64: b64OrNull(r.ancestors),
    }),
  },
  {
    table: "inode_value_block",
    query:
      "SELECT first_ordinal, last_ordinal, body FROM inode_value_block ORDER BY first_ordinal",
    mapRow: (r) => ({
      first_ordinal: r.first_ordinal,
      last_ordinal: r.last_ordinal,
      body_b64: bytesToB64(toBytes(r.body)),
    }),
  },
  {
    table: "content_signature",
    query: "SELECT slot, stamp, object_id, signature FROM content_signature ORDER BY slot",
    mapRow: (r) => ({
      slot: r.slot,
      stamp: r.stamp,
      object_id: bytesToHex(toBytes(r.object_id)),
      signature: bytesToHex(toBytes(r.signature)),
    }),
  },
  {
    table: "layer_stack",
    query:
      "SELECT layer_stack_id, name, scope_id, profile_id, head_layer_id FROM layer_stack ORDER BY layer_stack_id",
    mapRow: (r) => ({
      layer_stack_id: bytesToHex(toBytes(r.layer_stack_id)),
      name: r.name,
      scope_id: bytesToHex(toBytes(r.scope_id)),
      profile_id: bytesToHex(toBytes(r.profile_id)),
      head_layer_id: bytesToHex(toBytes(r.head_layer_id)),
    }),
  },
  {
    table: "layer",
    query:
      "SELECT layer_id, layer_stack_id, parent_layer_id, root_id, source_branch_id, logical, overwrote, source_commit_id, history_serial FROM layer ORDER BY history_serial, layer_id",
    mapRow: (r) => ({
      layer_id: bytesToHex(toBytes(r.layer_id)),
      layer_stack_id: bytesToHex(toBytes(r.layer_stack_id)),
      parent_layer_id: hexOrNull(r.parent_layer_id),
      root_id: bytesToHex(toBytes(r.root_id)),
      source_branch_id: hexOrNull(r.source_branch_id),
      logical: r.logical,
      overwrote_b64: bytesToB64(toBytes(r.overwrote)),
      source_commit_id: hexOrNull(r.source_commit_id),
      history_serial: r.history_serial,
    }),
  },
  {
    table: "commit",
    query:
      'SELECT commit_id, layer_stack_id, root_id, parent_commit_id, base_layer_id, second_parent_id, branch_id, via, message, merged_from_id, created_ms, logical, new_canonical, new_stored, new_metadata, lww, displaced_id, attempt, history_serial, caller FROM "commit" ORDER BY history_serial, commit_id',
    mapRow: (r) => ({
      commit_id: bytesToHex(toBytes(r.commit_id)),
      layer_stack_id: bytesToHex(toBytes(r.layer_stack_id)),
      root_id: bytesToHex(toBytes(r.root_id)),
      parent_commit_id: hexOrNull(r.parent_commit_id),
      base_layer_id: bytesToHex(toBytes(r.base_layer_id)),
      second_parent_id: hexOrNull(r.second_parent_id),
      branch_id: hexOrNull(r.branch_id),
      via: r.via,
      message: r.message,
      merged_from_id: hexOrNull(r.merged_from_id),
      created_ms: r.created_ms,
      logical: r.logical,
      new_canonical: r.new_canonical,
      new_stored: r.new_stored,
      new_metadata: r.new_metadata,
      lww_b64: bytesToB64(toBytes(r.lww)),
      displaced_id: hexOrNull(r.displaced_id),
      attempt: hexOrNull(r.attempt),
      history_serial: r.history_serial,
      caller: r.caller,
    }),
  },
  {
    table: "branch",
    query:
      "SELECT branch_id, layer_stack_id, name, base_layer_id, forked_from_id, head_commit_id FROM branch ORDER BY branch_id",
    mapRow: (r) => ({
      branch_id: bytesToHex(toBytes(r.branch_id)),
      layer_stack_id: bytesToHex(toBytes(r.layer_stack_id)),
      name: r.name,
      base_layer_id: bytesToHex(toBytes(r.base_layer_id)),
      forked_from_id: hexOrNull(r.forked_from_id),
      head_commit_id: hexOrNull(r.head_commit_id),
    }),
  },
  {
    table: "scope_allocator",
    query: "SELECT scope_id, highwater, authority_id FROM scope_allocator ORDER BY scope_id",
    mapRow: (r) => ({
      scope_id: bytesToHex(toBytes(r.scope_id)),
      highwater: r.highwater,
      authority_id: bytesToHex(toBytes(r.authority_id)),
    }),
  },
  {
    table: "binding_hint_block",
    query: "SELECT grp, seq, body FROM binding_hint_block ORDER BY grp, seq",
    mapRow: (r) => ({
      grp: r.grp,
      seq: r.seq,
      body_b64: bytesToB64(toBytes(r.body)),
    }),
  },
  {
    table: "layer_lineage",
    query:
      "SELECT layer_id, layer_stack_id, height, overwrote_count FROM layer_lineage ORDER BY layer_stack_id, height",
    mapRow: (r) => ({
      layer_id: bytesToHex(toBytes(r.layer_id)),
      layer_stack_id: bytesToHex(toBytes(r.layer_stack_id)),
      height: r.height,
      overwrote_count: r.overwrote_count,
    }),
  },
  {
    table: "commit_lineage",
    query: "SELECT commit_id, run, depth, newest, merged FROM commit_lineage ORDER BY run, depth",
    mapRow: (r) => ({
      commit_id: bytesToHex(toBytes(r.commit_id)),
      run: bytesToHex(toBytes(r.run)),
      depth: r.depth,
      newest: r.newest,
      merged: hexOrNull(r.merged),
    }),
  },
  {
    table: "absorbed",
    query: "SELECT run, depth, height FROM absorbed ORDER BY run, depth",
    mapRow: (r) => ({
      run: bytesToHex(toBytes(r.run)),
      depth: r.depth,
      height: r.height,
    }),
  },
  {
    table: "reach",
    query: "SELECT key, x, height FROM reach ORDER BY key, x",
    mapRow: (r) => ({
      key: bytesToHex(toBytes(r.key)),
      x: r.x,
      height: r.height,
    }),
  },
  {
    table: "file_digest",
    query: "SELECT digest, length, root FROM file_digest ORDER BY digest, length",
    mapRow: (r) => ({
      digest: bytesToHex(toBytes(r.digest)),
      length: r.length,
      root: bytesToHex(toBytes(r.root)),
    }),
  },
  {
    table: "branch_retired",
    query: "SELECT branch_id, removed_ms FROM branch_retired ORDER BY branch_id",
    mapRow: (r) => ({
      branch_id: bytesToHex(toBytes(r.branch_id)),
      removed_ms: r.removed_ms,
    }),
  },
  {
    table: "layer_stack_retired",
    query: "SELECT layer_stack_id, deleted_ms FROM layer_stack_retired ORDER BY layer_stack_id",
    mapRow: (r) => ({
      layer_stack_id: bytesToHex(toBytes(r.layer_stack_id)),
      deleted_ms: r.deleted_ms,
    }),
  },
  {
    table: "path_removed",
    query:
      "SELECT layer_stack_id, path_key, path, frontier_serial, removed_ms FROM path_removed ORDER BY layer_stack_id, path_key",
    mapRow: (r) => ({
      layer_stack_id: bytesToHex(toBytes(r.layer_stack_id)),
      path_key: bytesToHex(toBytes(r.path_key)),
      path_b64: bytesToB64(toBytes(r.path)),
      frontier_serial: r.frontier_serial,
      removed_ms: r.removed_ms,
    }),
  },
  {
    table: "project_epoch",
    query: "SELECT layer_stack_id, epoch FROM project_epoch ORDER BY layer_stack_id",
    mapRow: (r) => ({
      layer_stack_id: bytesToHex(toBytes(r.layer_stack_id)),
      epoch: r.epoch,
    }),
  },
  {
    table: "gc_intent",
    query:
      "SELECT op_id, kind, scope_kind, scope_id, workspace, sandbox, machine, project, branch, owner_runtime, owner_boot, state, uncertain, phase, generation, artifact, high_water, evidence, updated_ms FROM gc_intent ORDER BY op_id",
    mapRow: (r) => ({
      op_id: bytesToHex(toBytes(r.op_id)),
      kind: r.kind,
      scope_kind: r.scope_kind,
      scope_id: hexOrNull(r.scope_id),
      workspace: r.workspace,
      sandbox: r.sandbox,
      machine: r.machine,
      project: r.project,
      branch: r.branch,
      owner_runtime: r.owner_runtime,
      owner_boot: r.owner_boot,
      state: r.state,
      uncertain: r.uncertain,
      phase: r.phase,
      generation: r.generation,
      artifact: r.artifact,
      high_water: r.high_water,
      evidence: r.evidence,
      updated_ms: r.updated_ms,
    }),
  },
];

export async function createSnapshot(
  ctx: DurableObjectState,
  bucket: R2Bucket,
  compact: boolean,
): Promise<{
  snapshot_seq: number;
  snapshot_key: string;
  row_count: number;
  compacted_rows: number;
  head_seq: number;
  incarnation: number;
}> {
  const sql = ctx.storage.sql;

  const dump = ctx.storage.transactionSync(() => {
    const { cfMeta, historyMeta } = requireInitialized(sql);
    const snapshotSeq = cfMeta.head_seq;
    const incarnation = historyMeta.catalog_incarnation;
    const snapshotKey = `${cfMeta.r2_prefix}snapshots/${incarnation}/${snapshotSeq}.ndjson.gz`;

    const lines: string[] = [
      JSON.stringify({
        type: "header",
        schema_version: cfMeta.schema_version,
        catalog_id: bytesToHex(historyMeta.catalog_id),
        incarnation,
        snapshot_seq: snapshotSeq,
        r2_prefix: cfMeta.r2_prefix,
      }),
    ];

    let rowCount = 0;
    for (const spec of SNAPSHOT_TABLES) {
      const rows = sql.exec<Record<string, SqlStorageValue>>(spec.query).toArray();
      for (const row of rows) {
        lines.push(
          JSON.stringify({
            type: "row",
            table: spec.table,
            row: spec.mapRow(row),
          }),
        );
        rowCount += 1;
      }
    }

    lines.push(
      JSON.stringify({
        type: "footer",
        snapshot_seq: snapshotSeq,
        row_count: rowCount,
      }),
    );

    return {
      snapshotSeq,
      incarnation,
      snapshotKey,
      rowCount,
      ndjsonBytes: TEXT_ENCODER.encode(`${lines.join("\n")}\n`),
    };
  });

  const compressedStream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(dump.ndjsonBytes);
      controller.close();
    },
  }).pipeThrough(new CompressionStream("gzip"));

  const gzBuffer = await new Response(compressedStream).arrayBuffer();
  await bucket.put(dump.snapshotKey, gzBuffer, {
    httpMetadata: {
      contentType: "application/x-ndjson",
      contentEncoding: "gzip",
    },
    customMetadata: {
      snapshot_seq: String(dump.snapshotSeq),
      incarnation: String(dump.incarnation),
    },
  });

  const metaUpdate = ctx.storage.transactionSync(() => {
    const cur = getCfStoreMeta(sql)!;
    if (dump.snapshotSeq >= cur.snapshot_seq) {
      sql.exec(
        "UPDATE cf_store_meta SET snapshot_seq = ?, snapshot_key = ? WHERE id = 1",
        dump.snapshotSeq,
        dump.snapshotKey,
      );
    }
    const compactedRows = compact ? compactChangeLog(sql, dump.snapshotSeq) : 0;
    const latest = getCfStoreMeta(sql)!;
    return {
      headSeq: latest.head_seq,
      compactedRows,
    };
  });

  return {
    snapshot_seq: dump.snapshotSeq,
    snapshot_key: dump.snapshotKey,
    row_count: dump.rowCount,
    compacted_rows: metaUpdate.compactedRows,
    head_seq: metaUpdate.headSeq,
    incarnation: dump.incarnation,
  };
}

export async function fetchSnapshotStream(
  sql: SqlStorage,
  bucket: R2Bucket,
  seqParam: number | null,
): Promise<{
  stream: ReadableStream<Uint8Array>;
  snapshotSeq: number;
  snapshotKey: string;
  headSeq: number;
  incarnation: number;
}> {
  const { cfMeta, historyMeta } = requireInitialized(sql);
  const incarnation = historyMeta.catalog_incarnation;

  let targetSeq = cfMeta.snapshot_seq;
  let targetKey = cfMeta.snapshot_key;
  if (seqParam !== null) {
    if (!Number.isInteger(seqParam) || seqParam < 0) {
      throw new StoreHttpError(400, "invalid_input", "seq must be a non-negative integer");
    }
    targetSeq = seqParam;
    targetKey = `${cfMeta.r2_prefix}snapshots/${incarnation}/${seqParam}.ndjson.gz`;
  }

  if (!targetKey) {
    throw new StoreHttpError(404, "not_found", "no snapshot available");
  }

  const obj = await bucket.get(targetKey);
  if (!obj) {
    throw new StoreHttpError(404, "not_found", "snapshot object missing from R2");
  }

  const decompressed = obj.body.pipeThrough(new DecompressionStream("gzip"));
  return {
    stream: decompressed,
    snapshotSeq: targetSeq,
    snapshotKey: targetKey,
    headSeq: cfMeta.head_seq,
    incarnation,
  };
}
