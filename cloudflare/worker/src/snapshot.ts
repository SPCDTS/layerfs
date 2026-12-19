import { compactChangeLog } from "./changelog";
import { getCfStoreMeta, requireInitialized } from "./schema";
import { bytesToB64, bytesToHex, StoreHttpError, toBytes, toOptBytes, toSqlBlob } from "./types";

const TEXT_ENCODER = new TextEncoder();
const EMPTY_BYTES = new Uint8Array(0);
const SNAPSHOT_PAGE_ROWS = 256;
const SNAPSHOT_CHUNK_CHARS = 64 * 1024;
const R2_MULTIPART_PART_BYTES = 5 * 1024 * 1024;

interface TableDumpSpec {
  table: string;
  from: string;
  cols: string;
  orderCols: readonly string[];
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

function toBindKey(v: SqlStorageValue): SqlStorageValue {
  if (v instanceof ArrayBuffer || ArrayBuffer.isView(v)) {
    return toSqlBlob(toBytes(v));
  }
  return v;
}

const SNAPSHOT_TABLES: readonly TableDumpSpec[] = [
  {
    table: "store_policy",
    from: "store_policy",
    cols: "id, schema_version, format_profile, small_file_threshold_bytes, whole_file_delta_max_depth, chunk_delta_max_depth, metadata_delta_max_depth, next_pack_id, next_ordinal, trace_salt",
    orderCols: [],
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
    from: "store_totals",
    cols: "id, logical, canonical, stored, metadata, init_entries, init_files, init_bytes, init_canonical, init_stored, init_metadata, init_millis",
    orderCols: [],
    mapRow: (r) => ({ ...r }),
  },
  {
    table: "history_meta",
    from: "history_meta",
    cols: "id, catalog_id, catalog_incarnation, binding_key, identity_format, schema_version, next_history_serial, schema_source, schema_definition",
    orderCols: [],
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
    from: "pack",
    cols: "pack_id, domain, digest, length, directory",
    orderCols: ["pack_id"],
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
    from: "object_location",
    cols: "object_id, role, canonical_length, pack_id, group_number, record_number, ancestors",
    orderCols: ["object_id"],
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
    from: "inode_value_block",
    cols: "first_ordinal, last_ordinal, body",
    orderCols: ["first_ordinal"],
    mapRow: (r) => ({
      first_ordinal: r.first_ordinal,
      last_ordinal: r.last_ordinal,
      body_b64: bytesToB64(toBytes(r.body)),
    }),
  },
  {
    table: "content_signature",
    from: "content_signature",
    cols: "slot, stamp, object_id, signature",
    orderCols: ["slot"],
    mapRow: (r) => ({
      slot: r.slot,
      stamp: r.stamp,
      object_id: bytesToHex(toBytes(r.object_id)),
      signature: bytesToHex(toBytes(r.signature)),
    }),
  },
  {
    table: "layer_stack",
    from: "layer_stack",
    cols: "layer_stack_id, name, scope_id, profile_id, head_layer_id",
    orderCols: ["layer_stack_id"],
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
    from: "layer",
    cols: "layer_id, layer_stack_id, parent_layer_id, root_id, source_branch_id, logical, overwrote, source_commit_id, history_serial",
    orderCols: ["history_serial", "layer_id"],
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
    from: '"commit"',
    cols: "commit_id, layer_stack_id, root_id, parent_commit_id, base_layer_id, second_parent_id, branch_id, via, message, merged_from_id, created_ms, logical, new_canonical, new_stored, new_metadata, lww, displaced_id, attempt, history_serial, caller",
    orderCols: ["history_serial", "commit_id"],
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
    from: "branch",
    cols: "branch_id, layer_stack_id, name, base_layer_id, forked_from_id, head_commit_id",
    orderCols: ["branch_id"],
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
    from: "scope_allocator",
    cols: "scope_id, highwater, authority_id",
    orderCols: ["scope_id"],
    mapRow: (r) => ({
      scope_id: bytesToHex(toBytes(r.scope_id)),
      highwater: r.highwater,
      authority_id: bytesToHex(toBytes(r.authority_id)),
    }),
  },
  {
    table: "binding_hint_block",
    from: "binding_hint_block",
    cols: "grp, seq, body",
    orderCols: ["grp", "seq"],
    mapRow: (r) => ({
      grp: r.grp,
      seq: r.seq,
      body_b64: bytesToB64(toBytes(r.body)),
    }),
  },
  {
    table: "layer_lineage",
    from: "layer_lineage",
    cols: "layer_id, layer_stack_id, height, overwrote_count",
    orderCols: ["layer_stack_id", "height"],
    mapRow: (r) => ({
      layer_id: bytesToHex(toBytes(r.layer_id)),
      layer_stack_id: bytesToHex(toBytes(r.layer_stack_id)),
      height: r.height,
      overwrote_count: r.overwrote_count,
    }),
  },
  {
    table: "commit_lineage",
    from: "commit_lineage",
    cols: "commit_id, run, depth, newest, merged",
    orderCols: ["run", "depth"],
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
    from: "absorbed",
    cols: "run, depth, height",
    orderCols: ["run", "depth"],
    mapRow: (r) => ({
      run: bytesToHex(toBytes(r.run)),
      depth: r.depth,
      height: r.height,
    }),
  },
  {
    table: "reach",
    from: "reach",
    cols: "key, x, height",
    orderCols: ["key", "x"],
    mapRow: (r) => ({
      key: bytesToHex(toBytes(r.key)),
      x: r.x,
      height: r.height,
    }),
  },
  {
    table: "file_digest",
    from: "file_digest",
    cols: "digest, length, root",
    orderCols: ["digest", "length"],
    mapRow: (r) => ({
      digest: bytesToHex(toBytes(r.digest)),
      length: r.length,
      root: bytesToHex(toBytes(r.root)),
    }),
  },
  {
    table: "branch_retired",
    from: "branch_retired",
    cols: "branch_id, removed_ms",
    orderCols: ["branch_id"],
    mapRow: (r) => ({
      branch_id: bytesToHex(toBytes(r.branch_id)),
      removed_ms: r.removed_ms,
    }),
  },
  {
    table: "layer_stack_retired",
    from: "layer_stack_retired",
    cols: "layer_stack_id, deleted_ms",
    orderCols: ["layer_stack_id"],
    mapRow: (r) => ({
      layer_stack_id: bytesToHex(toBytes(r.layer_stack_id)),
      deleted_ms: r.deleted_ms,
    }),
  },
  {
    table: "path_removed",
    from: "path_removed",
    cols: "layer_stack_id, path_key, path, frontier_serial, removed_ms",
    orderCols: ["layer_stack_id", "path_key"],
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
    from: "project_epoch",
    cols: "layer_stack_id, epoch",
    orderCols: ["layer_stack_id"],
    mapRow: (r) => ({
      layer_stack_id: bytesToHex(toBytes(r.layer_stack_id)),
      epoch: r.epoch,
    }),
  },
  {
    table: "gc_intent",
    from: "gc_intent",
    cols: "op_id, kind, scope_kind, scope_id, workspace, sandbox, machine, project, branch, owner_runtime, owner_boot, state, uncertain, phase, generation, artifact, high_water, evidence, updated_ms",
    orderCols: ["op_id"],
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

function concatChunks(chunks: readonly Uint8Array[], totalBytes: number): Uint8Array {
  if (chunks.length === 1) {
    return chunks[0];
  }
  const out = new Uint8Array(totalBytes);
  let pos = 0;
  for (const c of chunks) {
    out.set(c, pos);
    pos += c.length;
  }
  return out;
}

function readTablePage(
  sql: SqlStorage,
  spec: TableDumpSpec,
  lastKeys: SqlStorageValue[] | null,
): Record<string, SqlStorageValue>[] {
  if (spec.orderCols.length === 0) {
    return sql
      .exec<Record<string, SqlStorageValue>>(`SELECT ${spec.cols} FROM ${spec.from}`)
      .toArray();
  }
  if (spec.orderCols.length === 1) {
    const k = spec.orderCols[0];
    if (!lastKeys) {
      return sql
        .exec<Record<string, SqlStorageValue>>(
          `SELECT ${spec.cols} FROM ${spec.from} ORDER BY ${k} LIMIT ?`,
          SNAPSHOT_PAGE_ROWS,
        )
        .toArray();
    }
    return sql
      .exec<Record<string, SqlStorageValue>>(
        `SELECT ${spec.cols} FROM ${spec.from} WHERE ${k} > ? ORDER BY ${k} LIMIT ?`,
        lastKeys[0],
        SNAPSHOT_PAGE_ROWS,
      )
      .toArray();
  }
  const [k1, k2] = spec.orderCols;
  if (!lastKeys) {
    return sql
      .exec<Record<string, SqlStorageValue>>(
        `SELECT ${spec.cols} FROM ${spec.from} ORDER BY ${k1}, ${k2} LIMIT ?`,
        SNAPSHOT_PAGE_ROWS,
      )
      .toArray();
  }
  return sql
    .exec<Record<string, SqlStorageValue>>(
      `SELECT ${spec.cols} FROM ${spec.from} WHERE (${k1}, ${k2}) > (?, ?) ORDER BY ${k1}, ${k2} LIMIT ?`,
      lastKeys[0],
      lastKeys[1],
      SNAPSHOT_PAGE_ROWS,
    )
    .toArray();
}

export async function createSnapshot(
  ctx: DurableObjectState,
  bucket: R2Bucket,
  compact: boolean,
  onSqlReadComplete?: () => void,
): Promise<{
  snapshot_seq: number;
  snapshot_key: string;
  row_count: number;
  compacted_rows: number;
  head_seq: number;
  incarnation: number;
}> {
  const sql = ctx.storage.sql;
  // Read all point-in-time SQLite snapshot pages synchronously into ~64 KiB UTF-8
  // chunks BEFORE the very first await so concurrent mutations do not wait on R2 upload.
  const collected = ctx.storage.transactionSync(() => {
    const { cfMeta, historyMeta } = requireInitialized(sql);
    const snapshotSeq = cfMeta.head_seq;
    const incarnation = historyMeta.catalog_incarnation;
    const snapshotKey = `${cfMeta.r2_prefix}snapshots/${incarnation}/${snapshotSeq}.ndjson.gz`;

    const rawChunks: Uint8Array[] = [];
    let rowCount = 0;
    let chunkBuf = `${JSON.stringify({
      type: "header",
      schema_version: cfMeta.schema_version,
      catalog_id: bytesToHex(historyMeta.catalog_id),
      incarnation,
      snapshot_seq: snapshotSeq,
      r2_prefix: cfMeta.r2_prefix,
    })}\n`;

    const flushSyncChunk = (force: boolean): void => {
      if (chunkBuf.length === 0 || (!force && chunkBuf.length < SNAPSHOT_CHUNK_CHARS)) {
        return;
      }
      rawChunks.push(TEXT_ENCODER.encode(chunkBuf));
      chunkBuf = "";
    };

    for (const spec of SNAPSHOT_TABLES) {
      let lastKeys: SqlStorageValue[] | null = null;
      while (true) {
        const rows = readTablePage(sql, spec, lastKeys);
        if (rows.length === 0) {
          break;
        }
        for (const row of rows) {
          chunkBuf += `${JSON.stringify({
            type: "row",
            table: spec.table,
            row: spec.mapRow(row),
          })}\n`;
          rowCount += 1;
          if (chunkBuf.length >= SNAPSHOT_CHUNK_CHARS) {
            flushSyncChunk(true);
          }
        }
        if (spec.orderCols.length === 0 || rows.length < SNAPSHOT_PAGE_ROWS) {
          break;
        }
        const tail = rows[rows.length - 1];
        lastKeys = spec.orderCols.map((col) => toBindKey(tail[col]));
      }
    }

    chunkBuf += `${JSON.stringify({
      type: "footer",
      snapshot_seq: snapshotSeq,
      row_count: rowCount,
    })}\n`;
    flushSyncChunk(true);

    return {
      snapshotSeq,
      incarnation,
      snapshotKey,
      rowCount,
      rawChunks,
    };
  });

  onSqlReadComplete?.();

  const { snapshotSeq, incarnation, snapshotKey, rowCount, rawChunks } = collected;
  const r2PutOptions: R2PutOptions = {
    httpMetadata: {
      contentType: "application/x-ndjson",
      contentEncoding: "gzip",
    },
    customMetadata: {
      snapshot_seq: String(snapshotSeq),
      incarnation: String(incarnation),
    },
  };

  const cs = new CompressionStream("gzip");
  const writer = cs.writable.getWriter();
  const reader = cs.readable.getReader();

  const uploadState: { multipart: R2MultipartUpload | null } = { multipart: null };
  const uploadedParts: R2UploadedPart[] = [];
  let partNumber = 1;
  let buffered: Uint8Array[] = [];
  let bufferedBytes = 0;

  const flushMultipartPart = async (force: boolean): Promise<void> => {
    if (bufferedBytes === 0) {
      return;
    }
    if (!force && bufferedBytes < R2_MULTIPART_PART_BYTES) {
      return;
    }
    if (!uploadState.multipart) {
      uploadState.multipart = await bucket.createMultipartUpload(snapshotKey, r2PutOptions);
    }
    const payload = concatChunks(buffered, bufferedBytes);
    buffered = [];
    bufferedBytes = 0;
    const part = await uploadState.multipart.uploadPart(partNumber++, payload);
    uploadedParts.push(part);
  };

  const consumeCompressed = (async () => {
    while (true) {
      const { value, done } = await reader.read();
      if (done) {
        break;
      }
      if (value && value.byteLength > 0) {
        buffered.push(value);
        bufferedBytes += value.byteLength;
        if (bufferedBytes >= R2_MULTIPART_PART_BYTES) {
          await flushMultipartPart(false);
        }
      }
    }
    if (uploadState.multipart) {
      await flushMultipartPart(true);
      await uploadState.multipart.complete(uploadedParts);
    } else {
      const single = concatChunks(buffered, bufferedBytes);
      buffered = [];
      bufferedBytes = 0;
      await bucket.put(snapshotKey, single, r2PutOptions);
    }
  })();
  // Prevent unhandled-rejection noise if producer throws before awaiting consumeCompressed
  consumeCompressed.catch(() => {});

  try {
    for (let i = 0; i < rawChunks.length; i++) {
      const chunk = rawChunks[i];
      rawChunks[i] = EMPTY_BYTES;
      await writer.write(chunk);
    }
    await writer.close();
    await consumeCompressed;
  } catch (err) {
    try {
      await writer.abort(err);
    } catch {
      // ignore stream abort failure
    }
    if (uploadState.multipart) {
      try {
        await uploadState.multipart.abort();
      } catch {
        // ignore R2 multipart abort failure
      }
    }
    throw err;
  }

  const metaUpdate = ctx.storage.transactionSync(() => {
    const cur = getCfStoreMeta(sql)!;
    if (snapshotSeq >= cur.snapshot_seq) {
      sql.exec(
        "UPDATE cf_store_meta SET snapshot_seq = ?, snapshot_key = ? WHERE id = 1",
        snapshotSeq,
        snapshotKey,
      );
    }
    const compactedRows = compact ? compactChangeLog(sql, snapshotSeq) : 0;
    const latest = getCfStoreMeta(sql)!;
    return {
      headSeq: latest.head_seq,
      compactedRows,
    };
  });

  return {
    snapshot_seq: snapshotSeq,
    snapshot_key: snapshotKey,
    row_count: rowCount,
    compacted_rows: metaUpdate.compactedRows,
    head_seq: metaUpdate.headSeq,
    incarnation,
  };
}

export function acceptsGzipEncoding(acceptEncoding: string | null | undefined): boolean {
  if (!acceptEncoding) {
    return false;
  }
  for (const part of acceptEncoding.split(",")) {
    const [codingRaw, ...params] = part.trim().split(";");
    const coding = codingRaw.trim().toLowerCase();
    if (coding !== "gzip" && coding !== "x-gzip") {
      continue;
    }
    let q = 1;
    for (const param of params) {
      const eq = param.indexOf("=");
      if (eq !== -1 && param.slice(0, eq).trim().toLowerCase() === "q") {
        const parsed = Number.parseFloat(param.slice(eq + 1).trim());
        if (Number.isFinite(parsed)) {
          q = parsed;
        }
      }
    }
    if (q > 0) {
      return true;
    }
  }
  return false;
}

export async function fetchSnapshotStream(
  sql: SqlStorage,
  bucket: R2Bucket,
  seqParam: number | null,
  acceptGzip: boolean | Headers | Request = false,
): Promise<{
  stream: ReadableStream<Uint8Array>;
  compressed: boolean;
  compressedBytes: number;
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

  const wantsGzip =
    typeof acceptGzip === "boolean"
      ? acceptGzip
      : acceptGzip instanceof Request
        ? acceptsGzipEncoding(
            acceptGzip.headers.get("X-Layerfs-Accept-Encoding") ??
              acceptGzip.headers.get("Accept-Encoding"),
          )
        : acceptsGzipEncoding(
            acceptGzip.get("X-Layerfs-Accept-Encoding") ?? acceptGzip.get("Accept-Encoding"),
          );

  if (wantsGzip) {
    return {
      stream: obj.body as ReadableStream<Uint8Array>,
      compressed: true,
      compressedBytes: obj.size,
      snapshotSeq: targetSeq,
      snapshotKey: targetKey,
      headSeq: cfMeta.head_seq,
      incarnation,
    };
  }

  const decompressed = obj.body.pipeThrough(new DecompressionStream("gzip"));
  return {
    stream: decompressed,
    compressed: false,
    compressedBytes: obj.size,
    snapshotSeq: targetSeq,
    snapshotKey: targetKey,
    headSeq: cfMeta.head_seq,
    incarnation,
  };
}
