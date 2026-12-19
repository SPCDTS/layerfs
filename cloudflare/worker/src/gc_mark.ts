import { decompress as zstdDecompress } from "fzstd";
import { decodeAncestors } from "./ancestors";
import { logEvent } from "./auth";
import { insertRowsChunked, selectByKeysChunked } from "./schema";
import { bytesToHex, hexToBytes, toBytes, toSqlBlob } from "./types";
import {
  wasmApplyPooledDelta,
  wasmDecodeInodeBlockRefs,
  wasmExtractFramedRecord,
  wasmExtractSparseDeltaBase,
  wasmInspectObjectReferences,
  wasmParsePackDirectory,
  wasmRoleHasReferences,
} from "./wasm";

const TEXT_DECODER = new TextDecoder();
const MARK_OBJECT_BATCH = 20;
const MAX_R2_FETCHES_PER_TICK = 16;
const MAX_DELTA_DEPTH = 64;

export function packIdKey(packId: number): Uint8Array {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigInt64(0, BigInt(packId), false);
  return buf;
}

export function roleHasReferences(role: number): boolean {
  return wasmRoleHasReferences(role);
}

export function readRootObjectIdsFromKeptAndLeases(
  sql: SqlStorage,
  nowMs: number,
): Uint8Array[] {
  const rootHexSet = new Set<string>();
  const roots: Uint8Array[] = [];

  const pushHex = (hex: string): void => {
    const lower = hex.toLowerCase();
    if (!rootHexSet.has(lower)) {
      rootHexSet.add(lower);
      roots.push(hexToBytes(lower));
    }
  };

  const keptRoots = sql
    .exec<{ root_id: ArrayBuffer }>(
      `SELECT COALESCE(c.root_id, l.root_id) AS root_id
       FROM kept_node k
       LEFT JOIN "commit" c ON k.kind = 'commit' AND c.commit_id = k.node_id
       LEFT JOIN layer l ON k.kind = 'layer' AND l.layer_id = k.node_id
       WHERE k.kind IN ('commit', 'layer')`,
    )
    .toArray();
  for (const r of keptRoots) {
    pushHex(bytesToHex(toBytes(r.root_id)));
  }

  const leases = sql
    .exec<{ pinned_roots: ArrayBuffer }>(
      "SELECT pinned_roots FROM mount_lease WHERE expires_ms > ?",
      nowMs,
    )
    .toArray();
  for (const lease of leases) {
    try {
      const parsed = JSON.parse(TEXT_DECODER.decode(toBytes(lease.pinned_roots))) as string[];
      for (const item of parsed) {
        if (item.length === 64) {
          pushHex(item);
        } else if (item.length === 66) {
          const nodeBytes = hexToBytes(item);
          const rows = sql
            .exec<{ root_id: ArrayBuffer }>(
              `SELECT root_id FROM "commit" WHERE commit_id = ?
               UNION ALL
               SELECT root_id FROM layer WHERE layer_id = ?
               LIMIT 1`,
              nodeBytes,
              nodeBytes,
            )
            .toArray();
          if (rows.length > 0) {
            pushHex(bytesToHex(toBytes(rows[0].root_id)));
          }
        }
      }
    } catch {
      // Ignore malformed pinned_roots entry safely
    }
  }

  return roots;
}

function u32le(b: Uint8Array, off: number): number {
  return (b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)) >>> 0;
}

function extractCanonicalReferences(
  sql: SqlStorage,
  role: number,
  body: Uint8Array,
): Uint8Array[] {
  const inspected = wasmInspectObjectReferences(role, body);
  if (!inspected) {
    return [];
  }
  if (inspected.kind === "direct") {
    return inspected.refs;
  }
  const ordinals = inspected.ordinals;
  if (ordinals.length === 0) {
    return [];
  }
  const minOrd = ordinals[0];
  const maxOrd = ordinals[ordinals.length - 1];
  const blocks = sql
    .exec<{ first_ordinal: number; last_ordinal: number; body: ArrayBuffer }>(
      `SELECT first_ordinal, last_ordinal, body
       FROM inode_value_block
       WHERE first_ordinal BETWEEN ? AND ? AND last_ordinal >= ?
       ORDER BY first_ordinal`,
      Math.max(1, minOrd - 254),
      maxOrd,
      minOrd,
    )
    .toArray();
  const refs: Uint8Array[] = [];
  for (const blk of blocks) {
    const decoded = wasmDecodeInodeBlockRefs(
      blk.first_ordinal,
      blk.last_ordinal,
      ordinals,
      toBytes(blk.body),
    );
    if (decoded) {
      refs.push(...decoded);
    }
  }
  return refs;
}

interface LocRow {
  object_id: ArrayBuffer;
  role: number;
  canonical_length: number;
  pack_id: number;
  group_number: number;
  record_number: number;
  ancestors: ArrayBuffer | null;
  domain: number;
  digest: ArrayBuffer;
  pack_length: number;
  directory: ArrayBuffer;
}

function queryLocations(sql: SqlStorage, ids: readonly Uint8Array[]): Map<string, LocRow> {
  const out = new Map<string, LocRow>();
  const rows = selectByKeysChunked<ArrayBuffer, LocRow & Record<string, SqlStorageValue>>(
    sql,
    (placeholders) =>
      `SELECT o.object_id, o.role, o.canonical_length, o.pack_id, o.group_number, o.record_number, o.ancestors,
              p.domain, p.digest, p.length AS pack_length, p.directory
       FROM object_location o
       JOIN pack p ON p.pack_id = o.pack_id
       WHERE o.object_id IN (${placeholders})`,
    ids.map((id) => toSqlBlob(id)),
  );
  for (const r of rows) {
    out.set(bytesToHex(toBytes(r.object_id)), r);
  }
  return out;
}

export async function markObjectsBatch(
  ctx: DurableObjectState,
  bucket: R2Bucket,
  r2Prefix: string,
): Promise<boolean> {
  const sql = ctx.storage.sql;
  const queued = sql
    .exec<{ object_id: ArrayBuffer }>(
      "SELECT object_id FROM gc_mark_queue WHERE state = 0 LIMIT ?",
      MARK_OBJECT_BATCH,
    )
    .toArray();
  if (queued.length === 0) {
    return false;
  }

  const batchIds = queued.map((q) => toBytes(q.object_id));
  const locMap = queryLocations(sql, batchIds);

  const packCache = new Map<number, Uint8Array | null>();
  const groupCache = new Map<string, Uint8Array | null>();
  let r2Fetches = 0;

  const fetchPackBytes = async (
    packId: number,
    digestBytes: Uint8Array,
    maxR2: number,
  ): Promise<{ ok: true; bytes: Uint8Array | null } | { ok: false }> => {
    if (packCache.has(packId)) {
      return { ok: true, bytes: packCache.get(packId)! };
    }
    if (r2Fetches >= maxR2) {
      return { ok: false };
    }
    r2Fetches += 1;
    const obj = await bucket.get(`${r2Prefix}packs/${bytesToHex(digestBytes)}`);
    const bytes = obj ? new Uint8Array(await obj.arrayBuffer()) : null;
    packCache.set(packId, bytes);
    return { ok: true, bytes };
  };

  const getOrdinaryRecord = async (
    loc: LocRow,
    maxR2: number,
  ): Promise<{ ok: true; record: Uint8Array | null } | { ok: false }> => {
    const dir = wasmParsePackDirectory(loc.pack_length, toBytes(loc.directory));
    if (!dir || dir.lane !== "ordinary" || loc.group_number >= dir.groups.length) {
      return { ok: true, record: null };
    }
    const gKey = `${loc.pack_id}:${loc.group_number}`;
    let groupBody = groupCache.get(gKey);
    if (groupBody === undefined) {
      const packRes = await fetchPackBytes(loc.pack_id, toBytes(loc.digest), maxR2);
      if (!packRes.ok) {
        return { ok: false };
      }
      if (!packRes.bytes || packRes.bytes.length < dir.used) {
        groupCache.set(gKey, null);
        return { ok: true, record: null };
      }
      const view = dir.groups[loc.group_number];
      const slice = packRes.bytes.subarray(view.start, view.end);
      try {
        groupBody = view.zstd ? zstdDecompress(slice) : slice;
      } catch {
        groupBody = null;
      }
      if (groupBody && groupBody.length !== view.decodedLength) {
        groupBody = null;
      }
      groupCache.set(gKey, groupBody);
    }
    if (!groupBody) {
      return { ok: true, record: null };
    }
    return { ok: true, record: wasmExtractFramedRecord(groupBody, loc.record_number) };
  };

  const inspectSparsePayloadBase = async (loc: LocRow, maxR2: number): Promise<Uint8Array | null> => {
    const dir = wasmParsePackDirectory(loc.pack_length, toBytes(loc.directory));
    if (!dir || dir.lane === "ordinary" || loc.group_number >= dir.groups.length) {
      return null;
    }
    if (r2Fetches >= maxR2) {
      return null;
    }
    const view = dir.groups[loc.group_number];
    const groupLen = view.end - view.start;
    if (groupLen < 8) {
      return null;
    }
    const digestHex = bytesToHex(toBytes(loc.digest));
    const headLen = Math.min(groupLen, 512);
    r2Fetches += 1;
    const headObj = await bucket.get(`${r2Prefix}packs/${digestHex}`, {
      range: { offset: view.start, length: headLen },
    });
    if (!headObj) {
      return null;
    }
    const head = new Uint8Array(await headObj.arrayBuffer());
    if (head.length < 4) {
      return null;
    }
    const count = u32le(head, 0);
    if (count === 0 || loc.record_number >= count) {
      return null;
    }
    const areaStart = 4 + 4 * count;
    const neededHeaderEnd = areaStart + 48;
    let recHeaderSlice: Uint8Array | null = null;
    if (neededHeaderEnd <= head.length) {
      const prevEnd = loc.record_number === 0 ? 0 : u32le(head, 4 + 4 * (loc.record_number - 1));
      const recStart = areaStart + prevEnd;
      if (recStart + 41 <= head.length) {
        recHeaderSlice = head.subarray(recStart, recStart + 41);
      } else if (r2Fetches < maxR2) {
        r2Fetches += 1;
        const recObj = await bucket.get(`${r2Prefix}packs/${digestHex}`, {
          range: { offset: view.start + recStart, length: Math.min(41, groupLen - recStart) },
        });
        recHeaderSlice = recObj ? new Uint8Array(await recObj.arrayBuffer()) : null;
      }
    } else if (4 + 4 * (loc.record_number + 1) <= groupLen && r2Fetches + 2 <= maxR2) {
      r2Fetches += 1;
      const dirObj = await bucket.get(`${r2Prefix}packs/${digestHex}`, {
        range: { offset: view.start + 4, length: 4 * count },
      });
      if (!dirObj) {
        return null;
      }
      const ends = new Uint8Array(await dirObj.arrayBuffer());
      const prevEnd = loc.record_number === 0 ? 0 : u32le(ends, 4 * (loc.record_number - 1));
      const recStart = areaStart + prevEnd;
      r2Fetches += 1;
      const recObj = await bucket.get(`${r2Prefix}packs/${digestHex}`, {
        range: { offset: view.start + recStart, length: Math.min(41, groupLen - recStart) },
      });
      recHeaderSlice = recObj ? new Uint8Array(await recObj.arrayBuffer()) : null;
    }
    if (!recHeaderSlice || recHeaderSlice.length === 0) {
      return null;
    }
    return wasmExtractSparseDeltaBase(dir.laneCode, recHeaderSlice);
  };

  const livePackIds = new Set<number>();
  const discoveredMap = new Map<string, Uint8Array>();
  const processedIds: Uint8Array[] = [];

  for (let idx = 0; idx < batchIds.length; idx++) {
    const objId = batchIds[idx];
    const objHex = bytesToHex(objId);
    const loc = locMap.get(objHex);
    if (!loc) {
      processedIds.push(objId);
      continue;
    }

    const markPackIdsForLoc = (row: LocRow): void => {
      livePackIds.add(row.pack_id);
      if (row.ancestors) {
        const decoded = decodeAncestors(row.pack_id, toBytes(row.ancestors));
        if (decoded) {
          for (const entry of decoded) {
            livePackIds.add(entry.packId);
          }
        }
      }
    };

    const enqueue = (id: Uint8Array): void => {
      if (id.length === 32) {
        const h = bytesToHex(id);
        if (!discoveredMap.has(h)) {
          discoveredMap.set(h, id);
        }
      }
    };

    markPackIdsForLoc(loc);

    if (!roleHasReferences(loc.role)) {
      if (!loc.ancestors) {
        const base = await inspectSparsePayloadBase(loc, MAX_R2_FETCHES_PER_TICK);
        if (base) {
          enqueue(base);
        }
      }
      processedIds.push(objId);
      continue;
    }

    const maxR2ForThis = idx === 0 ? 45 : MAX_R2_FETCHES_PER_TICK;
    const chain: Array<{
      baseBody?: Uint8Array;
      outputLength?: number;
      count?: number;
      instructions?: Uint8Array;
    }> = [];
    let curLoc: LocRow | undefined = loc;
    const seenChain = new Set<string>([objHex]);
    let abortedForBudget = false;
    let decodeFailed = false;

    for (let depth = 0; depth <= MAX_DELTA_DEPTH && curLoc; depth++) {
      const recRes = await getOrdinaryRecord(curLoc, maxR2ForThis);
      if (!recRes.ok) {
        abortedForBudget = true;
        break;
      }
      const record = recRes.record;
      if (!record || record.length < 1) {
        decodeFailed = true;
        break;
      }
      const tag = record[0];
      if (tag === 0) {
        chain.push({ baseBody: record.subarray(1) });
        break;
      }
      if (tag === 1 && record.length >= 41) {
        const baseId = record.slice(1, 33);
        const outputLength = u32le(record, 33);
        const count = u32le(record, 37);
        const instructions = record.subarray(41);
        enqueue(baseId);
        chain.push({ outputLength, count, instructions });
        const baseHex = bytesToHex(baseId);
        if (seenChain.has(baseHex)) {
          decodeFailed = true;
          break;
        }
        seenChain.add(baseHex);
        const nextLocMap = queryLocations(sql, [baseId]);
        curLoc = nextLocMap.get(baseHex);
        if (!curLoc) {
          decodeFailed = true;
          break;
        }
        markPackIdsForLoc(curLoc);
      } else {
        decodeFailed = true;
        break;
      }
    }

    if (abortedForBudget && idx > 0) {
      break;
    }

    if (!decodeFailed && chain.length > 0 && chain[chain.length - 1].baseBody) {
      let body: Uint8Array | null = chain[chain.length - 1].baseBody!;
      for (let i = chain.length - 2; i >= 0 && body; i--) {
        const step = chain[i];
        body = wasmApplyPooledDelta(body, step.instructions!, step.count!, step.outputLength!);
      }
      if (body) {
        const childRefs = extractCanonicalReferences(sql, loc.role, body);
        for (const c of childRefs) {
          enqueue(c);
        }
      } else {
        logEvent("warn", "gc_mark_delta_failed", { object_id: objHex, role: loc.role });
      }
    } else if (decodeFailed) {
      logEvent("warn", "gc_mark_decode_skipped", { object_id: objHex, role: loc.role });
    }

    processedIds.push(objId);
  }

  return ctx.storage.transactionSync(() => {
    const packRows = Array.from(livePackIds);
    insertRowsChunked(
      sql,
      "INSERT INTO gc_dead (kind, id)",
      2,
      packRows,
      (packId) => ["live_pack", toSqlBlob(packIdKey(packId))],
      "ON CONFLICT(kind, id) DO NOTHING",
    );

    const discRows = Array.from(discoveredMap.values());
    insertRowsChunked(
      sql,
      "INSERT INTO gc_mark_queue (object_id, state)",
      2,
      discRows,
      (id) => [toSqlBlob(id), 0],
      "ON CONFLICT(object_id) DO NOTHING",
    );

    for (let start = 0; start < processedIds.length; start += 90) {
      const slice = processedIds.slice(start, start + 90);
      const placeholders = slice.map(() => "?").join(",");
      sql.exec(
        `UPDATE gc_mark_queue SET state = 1 WHERE object_id IN (${placeholders})`,
        ...slice.map((id) => toSqlBlob(id)),
      );
    }

    const rem = sql
      .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM gc_mark_queue WHERE state = 0")
      .one().cnt;
    return rem > 0;
  });
}
