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
  WasmParsedPackDir,
  wasmParsePackDirectory,
  wasmRoleHasReferences,
} from "./wasm";

const TEXT_DECODER = new TextDecoder();
const MARK_OBJECT_BATCH = 64;
const MAX_R2_FETCHES_PER_TICK = 16;
const MAX_FIRST_ITEM_R2_FETCHES = 65;
const MAX_DELTA_DEPTH = 64;
const RECORD_COUNT_LIMIT = 8_191;
const RANGE_COALESCE_GAP_BYTES = 64 * 1024;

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

interface PackMeta {
  packId: number;
  digestHex: string;
  packLength: number;
  dir: WasmParsedPackDir | null;
}

interface OrdinaryGroupRequest {
  pm: PackMeta;
  groupNumber: number;
  minIdx: number;
  hintedGroups: readonly number[];
}

interface ChainWalkState {
  idx: number;
  objId: Uint8Array;
  objHex: string;
  rootLoc: LocRow;
  curLoc: LocRow | undefined;
  nextBaseId: Uint8Array | null;
  seenChain: Set<string>;
  chain: Array<{
    baseBody?: Uint8Array;
    outputLength?: number;
    count?: number;
    instructions?: Uint8Array;
  }>;
  livePacks: number[];
  enqueuedBases: Uint8Array[];
  done: boolean;
  abortedForBudget: boolean;
  decodeFailed: boolean;
}

function collectPackIdsForLoc(row: LocRow, out: number[]): void {
  out.push(row.pack_id);
  if (row.ancestors) {
    const decoded = decodeAncestors(row.pack_id, toBytes(row.ancestors));
    if (decoded) {
      for (const entry of decoded) {
        out.push(entry.packId);
      }
    }
  }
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
  const missingLocSet = new Set<string>();
  for (const id of batchIds) {
    const h = bytesToHex(id);
    if (!locMap.has(h)) {
      missingLocSet.add(h);
    }
  }

  const packMetaMap = new Map<number, PackMeta>();
  const getPackMeta = (loc: LocRow): PackMeta => {
    let pm = packMetaMap.get(loc.pack_id);
    if (!pm) {
      pm = {
        packId: loc.pack_id,
        digestHex: bytesToHex(toBytes(loc.digest)),
        packLength: loc.pack_length,
        dir: wasmParsePackDirectory(loc.pack_length, toBytes(loc.directory)),
      };
      packMetaMap.set(loc.pack_id, pm);
    }
    return pm;
  };
  for (const loc of locMap.values()) {
    getPackMeta(loc);
  }

  const ensureLocationsLoaded = (ids: readonly Uint8Array[]): void => {
    const toQuery: Uint8Array[] = [];
    const toQueryHex = new Set<string>();
    for (const id of ids) {
      const h = bytesToHex(id);
      if (!locMap.has(h) && !missingLocSet.has(h) && !toQueryHex.has(h)) {
        toQueryHex.add(h);
        toQuery.push(id);
      }
    }
    if (toQuery.length === 0) {
      return;
    }
    const fetched = queryLocations(sql, toQuery);
    for (const [h, row] of fetched) {
      locMap.set(h, row);
      getPackMeta(row);
    }
    for (const h of toQueryHex) {
      if (!locMap.has(h)) {
        missingLocSet.add(h);
      }
    }
  };

  const groupCache = new Map<string, Uint8Array | null>();
  const sparseHeadCache = new Map<string, Uint8Array | null>();
  const corruptPacks = new Set<number>();
  let r2Fetches = 0;

  const scheduleOrdinaryPrefetchTasks = (reqs: readonly OrdinaryGroupRequest[]): Promise<void>[] => {
    const byPack = new Map<
      number,
      { pm: PackMeta; required: Map<number, number>; hints: Set<number> }
    >();

    for (const req of reqs) {
      const { pm, groupNumber, minIdx, hintedGroups } = req;
      if (!pm.dir || pm.dir.lane !== "ordinary" || groupNumber >= pm.dir.groups.length) {
        continue;
      }
      const gKey = `${pm.packId}:${groupNumber}`;
      if (groupCache.has(gKey)) {
        continue;
      }
      if (corruptPacks.has(pm.packId)) {
        groupCache.set(gKey, null);
        continue;
      }
      let entry = byPack.get(pm.packId);
      if (!entry) {
        entry = { pm, required: new Map<number, number>(), hints: new Set<number>() };
        byPack.set(pm.packId, entry);
      }
      const prevIdx = entry.required.get(groupNumber);
      if (prevIdx === undefined || minIdx < prevIdx) {
        entry.required.set(groupNumber, minIdx);
      }
      for (const hg of hintedGroups) {
        if (hg < pm.dir.groups.length && !groupCache.has(`${pm.packId}:${hg}`)) {
          entry.hints.add(hg);
        }
      }
    }

    interface PlannedSpan {
      pm: PackMeta;
      spanStart: number;
      spanEnd: number;
      groups: number[];
      spanMinIdx: number;
    }
    const spans: PlannedSpan[] = [];

    for (const { pm, required, hints } of byPack.values()) {
      const dir = pm.dir!;
      const validGroups = new Map<number, number>();
      for (const [g, mIdx] of required) {
        const view = dir.groups[g];
        if (view.end <= view.start) {
          groupCache.set(`${pm.packId}:${g}`, null);
        } else {
          validGroups.set(g, mIdx);
        }
      }
      if (validGroups.size === 0) {
        continue;
      }

      // Include intra-pack delta ancestor hints that coalesce within RANGE_COALESCE_GAP_BYTES
      // of at least one required group so delta chains in the same pack resolve in 1 R2 GET.
      for (const hg of hints) {
        if (validGroups.has(hg)) {
          continue;
        }
        const hv = dir.groups[hg];
        if (hv.end <= hv.start) {
          continue;
        }
        for (const rg of validGroups.keys()) {
          const rv = dir.groups[rg];
          const gap =
            hv.end < rv.start ? rv.start - hv.end : rv.end < hv.start ? hv.start - rv.end : 0;
          if (gap <= RANGE_COALESCE_GAP_BYTES) {
            validGroups.set(hg, Number.POSITIVE_INFINITY);
            break;
          }
        }
      }

      const sortedGroups = Array.from(validGroups.keys()).sort(
        (a, b) => dir.groups[a].start - dir.groups[b].start,
      );

      let cur: PlannedSpan | null = null;
      for (const g of sortedGroups) {
        const v = dir.groups[g];
        const gIdx = validGroups.get(g)!;
        if (!cur) {
          cur = {
            pm,
            spanStart: v.start,
            spanEnd: v.end,
            groups: [g],
            spanMinIdx: gIdx,
          };
        } else if (v.start - cur.spanEnd <= RANGE_COALESCE_GAP_BYTES) {
          cur.spanEnd = Math.max(cur.spanEnd, v.end);
          cur.groups.push(g);
          cur.spanMinIdx = Math.min(cur.spanMinIdx, gIdx);
        } else {
          spans.push(cur);
          cur = {
            pm,
            spanStart: v.start,
            spanEnd: v.end,
            groups: [g],
            spanMinIdx: gIdx,
          };
        }
      }
      if (cur) {
        spans.push(cur);
      }
    }

    spans.sort((a, b) => a.spanMinIdx - b.spanMinIdx);

    const tasks: Promise<void>[] = [];
    for (const span of spans) {
      if (!Number.isFinite(span.spanMinIdx)) {
        continue;
      }
      const budget = span.spanMinIdx === 0 ? MAX_FIRST_ITEM_R2_FETCHES : MAX_R2_FETCHES_PER_TICK;
      if (r2Fetches >= budget) {
        continue;
      }
      r2Fetches += 1;
      const { pm, spanStart, spanEnd, groups } = span;
      const expectedLen = spanEnd - spanStart;
      const dir = pm.dir!;
      const key = `${r2Prefix}packs/${pm.digestHex}`;

      tasks.push(
        (async () => {
          let obj: R2ObjectBody | null = null;
          try {
            obj = await bucket.get(key, {
              range: { offset: spanStart, length: expectedLen },
            });
          } catch {
            obj = null;
          }
          if (!obj || obj.size < dir.used) {
            corruptPacks.add(pm.packId);
            for (const g of groups) {
              groupCache.set(`${pm.packId}:${g}`, null);
            }
            return;
          }
          const bytes = new Uint8Array(await obj.arrayBuffer());
          if (bytes.length !== expectedLen) {
            corruptPacks.add(pm.packId);
            for (const g of groups) {
              groupCache.set(`${pm.packId}:${g}`, null);
            }
            return;
          }
          for (const g of groups) {
            const view = dir.groups[g];
            const slice = bytes.subarray(view.start - spanStart, view.end - spanStart);
            let groupBody: Uint8Array | null;
            try {
              groupBody = view.zstd ? zstdDecompress(slice) : slice;
            } catch {
              groupBody = null;
            }
            if (groupBody && groupBody.length !== view.decodedLength) {
              groupBody = null;
            }
            groupCache.set(`${pm.packId}:${g}`, groupBody);
          }
        })(),
      );
    }

    return tasks;
  };

  const scheduleSparseHeaderPrefetchTasks = (
    items: ReadonlyArray<{ idx: number; loc: LocRow }>,
  ): Promise<void>[] => {
    const pending = new Map<string, { pm: PackMeta; groupNumber: number; minIdx: number }>();
    for (const { idx, loc } of items) {
      const pm = getPackMeta(loc);
      if (!pm.dir || pm.dir.lane === "ordinary" || loc.group_number >= pm.dir.groups.length) {
        continue;
      }
      const view = pm.dir.groups[loc.group_number];
      if (view.end - view.start < 8) {
        continue;
      }
      const sKey = `${pm.packId}:${loc.group_number}`;
      if (sparseHeadCache.has(sKey)) {
        continue;
      }
      if (corruptPacks.has(pm.packId)) {
        sparseHeadCache.set(sKey, null);
        continue;
      }
      const existing = pending.get(sKey);
      if (!existing || idx < existing.minIdx) {
        pending.set(sKey, { pm, groupNumber: loc.group_number, minIdx: idx });
      }
    }

    const ordered = Array.from(pending.values()).sort((a, b) => a.minIdx - b.minIdx);
    const tasks: Promise<void>[] = [];
    for (const item of ordered) {
      const budget = item.minIdx === 0 ? MAX_FIRST_ITEM_R2_FETCHES : MAX_R2_FETCHES_PER_TICK;
      if (r2Fetches >= budget) {
        continue;
      }
      r2Fetches += 1;
      const { pm, groupNumber } = item;
      const dir = pm.dir!;
      const view = dir.groups[groupNumber];
      const headLen = Math.min(view.end - view.start, 512);
      const sKey = `${pm.packId}:${groupNumber}`;
      const key = `${r2Prefix}packs/${pm.digestHex}`;

      tasks.push(
        (async () => {
          let headObj: R2ObjectBody | null = null;
          try {
            headObj = await bucket.get(key, {
              range: { offset: view.start, length: headLen },
            });
          } catch {
            headObj = null;
          }
          if (!headObj || headObj.size < dir.used) {
            corruptPacks.add(pm.packId);
            sparseHeadCache.set(sKey, null);
            return;
          }
          const head = new Uint8Array(await headObj.arrayBuffer());
          sparseHeadCache.set(sKey, head.length === headLen ? head : null);
        })(),
      );
    }
    return tasks;
  };

  const inspectSparsePayloadBase = async (
    loc: LocRow,
    maxR2: number,
  ): Promise<{ ok: true; base: Uint8Array | null } | { ok: false }> => {
    const pm = getPackMeta(loc);
    const dir = pm.dir;
    if (!dir || dir.lane === "ordinary" || loc.group_number >= dir.groups.length) {
      return { ok: true, base: null };
    }
    const view = dir.groups[loc.group_number];
    const groupLen = view.end - view.start;
    if (groupLen < 8) {
      return { ok: true, base: null };
    }
    const sKey = `${pm.packId}:${loc.group_number}`;
    const key = `${r2Prefix}packs/${pm.digestHex}`;
    if (!sparseHeadCache.has(sKey)) {
      if (corruptPacks.has(pm.packId)) {
        return { ok: true, base: null };
      }
      if (r2Fetches >= maxR2) {
        return { ok: false };
      }
      const headLen = Math.min(groupLen, 512);
      r2Fetches += 1;
      let headObj: R2ObjectBody | null = null;
      try {
        headObj = await bucket.get(key, {
          range: { offset: view.start, length: headLen },
        });
      } catch {
        headObj = null;
      }
      if (!headObj || headObj.size < dir.used) {
        corruptPacks.add(pm.packId);
        sparseHeadCache.set(sKey, null);
        return { ok: true, base: null };
      }
      const fetched = new Uint8Array(await headObj.arrayBuffer());
      sparseHeadCache.set(sKey, fetched.length === headLen ? fetched : null);
    }
    const head = sparseHeadCache.get(sKey) ?? null;
    if (!head || head.length < 4) {
      return { ok: true, base: null };
    }
    const count = u32le(head, 0);
    if (
      count <= 0 ||
      count > RECORD_COUNT_LIMIT ||
      loc.record_number >= count ||
      4 + 4 * count > groupLen
    ) {
      return { ok: true, base: null };
    }
    const areaStart = 4 + 4 * count;
    const neededHeaderEnd = areaStart + 48;
    let recHeaderSlice: Uint8Array | null = null;
    if (neededHeaderEnd <= head.length) {
      const prevEnd = loc.record_number === 0 ? 0 : u32le(head, 4 + 4 * (loc.record_number - 1));
      const recStart = areaStart + prevEnd;
      if (recStart >= groupLen) {
        return { ok: true, base: null };
      }
      if (recStart + 41 <= head.length) {
        recHeaderSlice = head.subarray(recStart, recStart + 41);
      } else {
        if (r2Fetches >= maxR2) {
          return { ok: false };
        }
        r2Fetches += 1;
        const sliceLen = Math.min(41, groupLen - recStart);
        let recObj: R2ObjectBody | null = null;
        try {
          recObj = await bucket.get(key, {
            range: { offset: view.start + recStart, length: sliceLen },
          });
        } catch {
          recObj = null;
        }
        recHeaderSlice = recObj ? new Uint8Array(await recObj.arrayBuffer()) : null;
      }
    } else if (4 + 4 * count <= groupLen) {
      if (r2Fetches + 2 > maxR2) {
        return { ok: false };
      }
      r2Fetches += 1;
      let dirObj: R2ObjectBody | null = null;
      try {
        dirObj = await bucket.get(key, {
          range: { offset: view.start + 4, length: 4 * count },
        });
      } catch {
        dirObj = null;
      }
      if (!dirObj) {
        return { ok: true, base: null };
      }
      const ends = new Uint8Array(await dirObj.arrayBuffer());
      if (ends.length < 4 * count) {
        return { ok: true, base: null };
      }
      const prevEnd = loc.record_number === 0 ? 0 : u32le(ends, 4 * (loc.record_number - 1));
      const recStart = areaStart + prevEnd;
      if (recStart >= groupLen) {
        return { ok: true, base: null };
      }
      r2Fetches += 1;
      const sliceLen = Math.min(41, groupLen - recStart);
      let recObj: R2ObjectBody | null = null;
      try {
        recObj = await bucket.get(key, {
          range: { offset: view.start + recStart, length: sliceLen },
        });
      } catch {
        recObj = null;
      }
      recHeaderSlice = recObj ? new Uint8Array(await recObj.arrayBuffer()) : null;
    }
    if (!recHeaderSlice || recHeaderSlice.length === 0) {
      return { ok: true, base: null };
    }
    return { ok: true, base: wasmExtractSparseDeltaBase(dir.laneCode, recHeaderSlice) };
  };

  const livePackIds = new Set<number>();
  const discoveredMap = new Map<string, Uint8Array>();
  const processedIds: Uint8Array[] = [];

  const enqueue = (id: Uint8Array): void => {
    if (id.length === 32) {
      const h = bytesToHex(id);
      if (!discoveredMap.has(h)) {
        discoveredMap.set(h, id);
      }
    }
  };

  // Partition batch items and issue Wave 0 R2 fetches concurrently via Promise.all
  const wave0OrdinaryReqs: OrdinaryGroupRequest[] = [];
  const wave0SparseItems: Array<{ idx: number; objId: Uint8Array; loc: LocRow }> = [];
  const ordinaryItems: ChainWalkState[] = [];

  for (let idx = 0; idx < batchIds.length; idx++) {
    const objId = batchIds[idx];
    const objHex = bytesToHex(objId);
    const loc = locMap.get(objHex);
    if (!loc) {
      processedIds.push(objId);
      continue;
    }
    if (!roleHasReferences(loc.role)) {
      if (loc.ancestors) {
        const packs: number[] = [];
        collectPackIdsForLoc(loc, packs);
        for (const p of packs) {
          livePackIds.add(p);
        }
        processedIds.push(objId);
      } else {
        wave0SparseItems.push({ idx, objId, loc });
      }
      continue;
    }

    const pm = getPackMeta(loc);
    const hintedGroups: number[] = [];
    const initialLivePacks: number[] = [loc.pack_id];
    if (loc.ancestors) {
      const decoded = decodeAncestors(loc.pack_id, toBytes(loc.ancestors));
      if (decoded) {
        for (const entry of decoded) {
          initialLivePacks.push(entry.packId);
          if (entry.packId === loc.pack_id) {
            hintedGroups.push(entry.groupNumber);
          }
        }
      }
    }

    wave0OrdinaryReqs.push({
      pm,
      groupNumber: loc.group_number,
      minIdx: idx,
      hintedGroups,
    });
    ordinaryItems.push({
      idx,
      objId,
      objHex,
      rootLoc: loc,
      curLoc: loc,
      nextBaseId: null,
      seenChain: new Set<string>([objHex]),
      chain: [],
      livePacks: initialLivePacks,
      enqueuedBases: [],
      done: false,
      abortedForBudget: false,
      decodeFailed: false,
    });
  }

  const wave0Tasks = [
    ...scheduleOrdinaryPrefetchTasks(wave0OrdinaryReqs),
    ...scheduleSparseHeaderPrefetchTasks(wave0SparseItems),
  ];
  if (wave0Tasks.length > 0) {
    await Promise.all(wave0Tasks);
  }

  for (const sp of wave0SparseItems) {
    const maxR2ForThis = sp.idx === 0 ? MAX_FIRST_ITEM_R2_FETCHES : MAX_R2_FETCHES_PER_TICK;
    const baseRes = await inspectSparsePayloadBase(sp.loc, maxR2ForThis);
    if (!baseRes.ok && sp.idx > 0) {
      continue;
    }
    const packs: number[] = [];
    collectPackIdsForLoc(sp.loc, packs);
    for (const p of packs) {
      livePackIds.add(p);
    }
    if (baseRes.ok && baseRes.base) {
      enqueue(baseRes.base);
    }
    processedIds.push(sp.objId);
  }

  // Advance ordinary delta chains wave-by-wave with batched SQLite queries & parallel R2 fetches
  for (let depth = 0; depth <= MAX_DELTA_DEPTH; depth++) {
    const active = ordinaryItems.filter(
      (st) => !st.done && !st.abortedForBudget && !st.decodeFailed && st.curLoc !== undefined,
    );
    if (active.length === 0) {
      break;
    }

    if (depth > 0) {
      const waveReqs: OrdinaryGroupRequest[] = active.map((st) => {
        const curLoc = st.curLoc!;
        const pm = getPackMeta(curLoc);
        return {
          pm,
          groupNumber: curLoc.group_number,
          minIdx: st.idx,
          hintedGroups: [],
        };
      });
      const waveTasks = scheduleOrdinaryPrefetchTasks(waveReqs);
      if (waveTasks.length > 0) {
        await Promise.all(waveTasks);
      }
    }

    const nextBaseIds: Uint8Array[] = [];
    for (const st of active) {
      const curLoc = st.curLoc!;
      const pm = getPackMeta(curLoc);
      if (!pm.dir || pm.dir.lane !== "ordinary" || curLoc.group_number >= pm.dir.groups.length) {
        st.decodeFailed = true;
        continue;
      }
      const gKey = `${pm.packId}:${curLoc.group_number}`;
      if (!groupCache.has(gKey)) {
        st.abortedForBudget = true;
        continue;
      }
      const groupBody = groupCache.get(gKey) ?? null;
      const record = groupBody ? wasmExtractFramedRecord(groupBody, curLoc.record_number) : null;
      if (!record || record.length < 1) {
        st.decodeFailed = true;
        continue;
      }
      const tag = record[0];
      if (tag === 0) {
        st.chain.push({ baseBody: record.subarray(1) });
        st.done = true;
        continue;
      }
      if (tag === 1 && record.length >= 41) {
        const baseId = record.slice(1, 33);
        const outputLength = u32le(record, 33);
        const count = u32le(record, 37);
        const instructions = record.subarray(41);
        st.enqueuedBases.push(baseId);
        st.chain.push({ outputLength, count, instructions });
        const baseHex = bytesToHex(baseId);
        if (st.seenChain.has(baseHex)) {
          st.decodeFailed = true;
          continue;
        }
        st.seenChain.add(baseHex);
        st.nextBaseId = baseId;
        nextBaseIds.push(baseId);
      } else {
        st.decodeFailed = true;
      }
    }

    if (depth < MAX_DELTA_DEPTH && nextBaseIds.length > 0) {
      ensureLocationsLoaded(nextBaseIds);
      for (const st of active) {
        if (!st.nextBaseId) {
          continue;
        }
        const baseHex = bytesToHex(st.nextBaseId);
        st.nextBaseId = null;
        const nextLoc = locMap.get(baseHex);
        if (!nextLoc) {
          st.decodeFailed = true;
          continue;
        }
        st.curLoc = nextLoc;
        collectPackIdsForLoc(nextLoc, st.livePacks);
      }
    }
  }

  for (const st of ordinaryItems) {
    if (st.abortedForBudget && st.idx > 0) {
      continue;
    }
    for (const p of st.livePacks) {
      livePackIds.add(p);
    }
    for (const b of st.enqueuedBases) {
      enqueue(b);
    }

    if (!st.decodeFailed && st.chain.length > 0 && st.chain[st.chain.length - 1].baseBody) {
      let body: Uint8Array | null = st.chain[st.chain.length - 1].baseBody!;
      for (let i = st.chain.length - 2; i >= 0 && body; i--) {
        const step = st.chain[i];
        body = wasmApplyPooledDelta(body, step.instructions!, step.count!, step.outputLength!);
      }
      if (body) {
        const childRefs = extractCanonicalReferences(sql, st.rootLoc.role, body);
        for (const c of childRefs) {
          enqueue(c);
        }
      } else {
        logEvent("warn", "gc_mark_delta_failed", { object_id: st.objHex, role: st.rootLoc.role });
      }
    } else if (st.decodeFailed) {
      logEvent("warn", "gc_mark_decode_skipped", { object_id: st.objHex, role: st.rootLoc.role });
    }

    processedIds.push(st.objId);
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
