import { decompress as zstdDecompress } from "fzstd";
import { decodeAncestors } from "./ancestors";
import { logEvent } from "./auth";
import { insertRowsChunked, selectByKeysChunked } from "./schema";
import { bytesToHex, toBytes, toSqlBlob } from "./types";

const TEXT_DECODER = new TextDecoder();
const PACK_MAGIC = [0x4c, 0x46, 0x50, 0x41, 0x43, 0x4b, 0x00, 0x00];
const HEADER_LEN = 24;
const MARK_OBJECT_BATCH = 20;
const MAX_R2_FETCHES_PER_TICK = 16;
const MAX_DELTA_DEPTH = 64;

const ORDINARY_VERSIONS = new Set([9, 19, 24, 26]);
const CHUNK_VERSIONS = new Set([10, 15, 20, 25]);
const WHOLE_FILE_VERSIONS = new Set([11, 14, 17, 18, 23]);
const SINGLETON_VERSIONS = new Set([13, 16]);
const SIZED_VERSIONS = new Set([23, 24, 25, 26]);
const TIGHT_VERSIONS = new Set([18, 19, 20]);

export function packIdKey(packId: number): Uint8Array {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigInt64(0, BigInt(packId), false);
  return buf;
}

export function roleHasReferences(role: number): boolean {
  // WholeFile(1), Chunk(2), DirectoryLeaf(7), Symlink(13) carry no object references.
  return role !== 1 && role !== 2 && role !== 7 && role !== 13;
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
      const out = new Uint8Array(32);
      for (let i = 0; i < 32; i++) {
        out[i] = Number.parseInt(lower.slice(i * 2, i * 2 + 2), 16);
      }
      roots.push(out);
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
          const nodeBytes = new Uint8Array(33);
          for (let i = 0; i < 33; i++) {
            nodeBytes[i] = Number.parseInt(item.slice(i * 2, i * 2 + 2), 16);
          }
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

interface ParsedGroupView {
  start: number;
  end: number;
  decodedLength: number;
  zstd: boolean;
}

interface ParsedPackDir {
  lane: "ordinary" | "chunk" | "whole_file" | "singleton";
  groupCount: number;
  used: number;
  bodyOffset: number;
  groups: ParsedGroupView[];
}

function u16be(b: Uint8Array, off: number): number {
  return (b[off] << 8) | b[off + 1];
}

function u32be(b: Uint8Array, off: number): number {
  return ((b[off] << 24) | (b[off + 1] << 16) | (b[off + 2] << 8) | b[off + 3]) >>> 0;
}

function u32le(b: Uint8Array, off: number): number {
  return (b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)) >>> 0;
}

function bytesEq(a: Uint8Array, start: number, ascii: string): boolean {
  if (start + ascii.length > a.length) {
    return false;
  }
  for (let i = 0; i < ascii.length; i++) {
    if (a[start + i] !== ascii.charCodeAt(i)) {
      return false;
    }
  }
  return true;
}

function parsePackDirectory(dir: Uint8Array, expectedLen: number): ParsedPackDir | null {
  if (dir.length < HEADER_LEN) {
    return null;
  }
  for (let i = 0; i < 8; i++) {
    if (dir[i] !== PACK_MAGIC[i]) {
      return null;
    }
  }
  const version = u32le(dir, 8);
  const groupCount = u32le(dir, 12);
  const used = u32le(dir, 16);
  const reserved = u32le(dir, 20);
  if (reserved !== 0 || used !== expectedLen || groupCount === 0) {
    return null;
  }

  let lane: ParsedPackDir["lane"];
  let entryLen = 16;
  let slots = 256;
  if (ORDINARY_VERSIONS.has(version)) {
    lane = "ordinary";
    slots = SIZED_VERSIONS.has(version) ? groupCount : TIGHT_VERSIONS.has(version) ? 16 : 256;
  } else if (CHUNK_VERSIONS.has(version)) {
    lane = "chunk";
    slots = SIZED_VERSIONS.has(version) ? groupCount : TIGHT_VERSIONS.has(version) ? 16 : 256;
  } else if (WHOLE_FILE_VERSIONS.has(version)) {
    lane = "whole_file";
    entryLen = 4;
    slots = SIZED_VERSIONS.has(version) ? groupCount : TIGHT_VERSIONS.has(version) ? 16 : 256;
  } else if (SINGLETON_VERSIONS.has(version)) {
    lane = "singleton";
    slots = 1;
    if (groupCount !== 1) {
      return null;
    }
  } else {
    return null;
  }

  const bodyOffset = HEADER_LEN + entryLen * slots;
  if (dir.length < bodyOffset || used < bodyOffset + 1) {
    return null;
  }

  const groups: ParsedGroupView[] = [];
  if (lane === "whole_file") {
    let start = bodyOffset;
    for (let i = 0; i < groupCount; i++) {
      const declared = u32le(dir, HEADER_LEN + 4 * i);
      if (declared !== start) {
        return null;
      }
      const end = i + 1 === groupCount ? used : u32le(dir, HEADER_LEN + 4 * (i + 1));
      if (end <= start || end > used) {
        return null;
      }
      groups.push({ start, end, decodedLength: end - start, zstd: false });
      start = end;
    }
  } else {
    let offset = bodyOffset;
    for (let i = 0; i < groupCount; i++) {
      const eOff = HEADER_LEN + 16 * i;
      const start = u32le(dir, eOff);
      const encoded = u32le(dir, eOff + 4);
      const decodedLength = u32le(dir, eOff + 8);
      const codecByte = dir[eOff + 12];
      if (start !== offset || encoded === 0 || decodedLength === 0) {
        return null;
      }
      const end = start + encoded;
      if (end > used) {
        return null;
      }
      if (codecByte !== 0 && codecByte !== 1) {
        return null;
      }
      groups.push({ start, end, decodedLength, zstd: codecByte === 1 });
      offset = end;
    }
    if (offset !== used) {
      return null;
    }
  }

  return { lane, groupCount, used, bodyOffset, groups };
}

function extractFramedRecord(groupBody: Uint8Array, recordNumber: number): Uint8Array | null {
  if (groupBody.length < 4) {
    return null;
  }
  const count = u32le(groupBody, 0);
  if (count === 0 || recordNumber >= count || 4 + 4 * count > groupBody.length) {
    return null;
  }
  const areaStart = 4 + 4 * count;
  const prevEnd = recordNumber === 0 ? 0 : u32le(groupBody, 4 + 4 * (recordNumber - 1));
  const curEnd = u32le(groupBody, 4 + 4 * recordNumber);
  const start = areaStart + prevEnd;
  const end = areaStart + curEnd;
  if (end <= start || end > groupBody.length) {
    return null;
  }
  return groupBody.subarray(start, end);
}

function applyPooledDelta(
  base: Uint8Array,
  instructions: Uint8Array,
  count: number,
  outputLength: number,
): Uint8Array | null {
  const out = new Uint8Array(outputLength);
  let cursor = 0;
  let outPos = 0;
  for (let i = 0; i < count; i++) {
    if (cursor >= instructions.length) {
      return null;
    }
    const opcode = instructions[cursor++];
    if (opcode === 0) {
      if (cursor + 8 > instructions.length) {
        return null;
      }
      const off = u32le(instructions, cursor);
      const len = u32le(instructions, cursor + 4);
      cursor += 8;
      if (off + len > base.length || outPos + len > outputLength) {
        return null;
      }
      out.set(base.subarray(off, off + len), outPos);
      outPos += len;
    } else if (opcode === 1) {
      if (cursor + 4 > instructions.length) {
        return null;
      }
      const len = u32le(instructions, cursor);
      cursor += 4;
      if (cursor + len > instructions.length || outPos + len > outputLength) {
        return null;
      }
      out.set(instructions.subarray(cursor, cursor + len), outPos);
      cursor += len;
      outPos += len;
    } else {
      return null;
    }
  }
  return outPos === outputLength && cursor === instructions.length ? out : null;
}

function readLeb128U64(buf: Uint8Array, state: { at: number }): bigint | null {
  let val = 0n;
  for (let shift = 0n; shift < 64n; shift += 7n) {
    if (state.at >= buf.length) {
      return null;
    }
    const byte = buf[state.at++];
    val |= BigInt(byte & 0x7f) << shift;
    if (byte < 0x80) {
      return val;
    }
  }
  return null;
}

function decodeInodeValueBlockRefs(
  first: number,
  last: number,
  body: Uint8Array,
  wantedOrdinals: Set<number>,
): Uint8Array[] | null {
  if (body.length < 7 || last < first) {
    return null;
  }
  // Format 1 body + 4-byte CRC32C trailer
  const content = body.subarray(0, body.length - 4);
  if (content[0] !== 1) {
    return null;
  }
  const count = content[1];
  const modeCount = content[2];
  if (count === 0 || last - first + 1 !== count) {
    return null;
  }
  const state = { at: 3 + modeCount * 4 };
  if (state.at > content.length) {
    return null;
  }
  const refs: Uint8Array[] = [];
  for (let idx = 0; idx < count; idx++) {
    const ord = first + idx;
    const needed = wantedOrdinals.has(ord);
    if (state.at >= content.length) {
      return null;
    }
    const tag = content[state.at++];
    if (tag === 0xff) {
      if (state.at + 73 > content.length) {
        return null;
      }
      const val = content.subarray(state.at, state.at + 73);
      state.at += 73;
      if (needed) {
        refs.push(val.slice(9, 41));
        if ((val[0] & 0x80) === 0) {
          refs.push(val.slice(41, 73));
        }
      }
      continue;
    }
    const refCnt = readLeb128U64(content, state);
    if (refCnt === null || state.at + 32 > content.length) {
      return null;
    }
    const contentRoot = content.slice(state.at, state.at + 32);
    state.at += 32;
    if ((tag & 0x80) === 0) {
      if (state.at + 32 > content.length) {
        return null;
      }
      const attrRoot = content.slice(state.at, state.at + 32);
      state.at += 32;
      if (needed) {
        refs.push(contentRoot, attrRoot);
      }
    } else {
      if (state.at >= content.length) {
        return null;
      }
      state.at += 1; // mode index
      const dz = readLeb128U64(content, state);
      if (dz === null || state.at + 4 > content.length) {
        return null;
      }
      state.at += 4; // nanos
      if (needed) {
        refs.push(contentRoot);
      }
    }
  }
  return refs;
}

function decodeCanonicalValue(canonical: Uint8Array): Uint8Array | null {
  if (canonical.length < 13 || !bytesEq(canonical, 0, "LFSO") || canonical[4] !== 1) {
    return null;
  }
  const payloadLen = u32be(canonical, 5);
  const valueLen = u32be(canonical, 9);
  if (payloadLen !== valueLen + 4 || 13 + valueLen !== canonical.length) {
    return null;
  }
  return canonical.subarray(13);
}

function extractCanonicalReferences(
  sql: SqlStorage,
  role: number,
  body: Uint8Array,
): Uint8Array[] {
  const refs: Uint8Array[] = [];

  if (role === 6) {
    // InodeLeaf: may be physical pooled body (44 + count*12) or canonical leaf (44 + count*81)
    if (body.length < 44 || !bytesEq(body, 0, "LFSO") || !bytesEq(body, 13, "LFS6INT\0")) {
      return refs;
    }
    const count = u16be(body, 13 + 13);
    if (body.length === 44 + count * 12) {
      const wanted = new Set<number>();
      for (let i = 0; i < count; i++) {
        const off = 44 + i * 12;
        wanted.add(u32be(body, off + 8));
      }
      if (wanted.size === 0) {
        return refs;
      }
      const sorted = Array.from(wanted).sort((a, b) => a - b);
      const minOrd = sorted[0];
      const maxOrd = sorted[sorted.length - 1];
      const blocks = sql
        .exec<{ first_ordinal: number; last_ordinal: number; body: ArrayBuffer }>(
          `SELECT first_ordinal, last_ordinal, body
           FROM inode_value_block
           WHERE last_ordinal >= ? AND first_ordinal <= ?
           ORDER BY first_ordinal`,
          minOrd,
          maxOrd,
        )
        .toArray();
      for (const blk of blocks) {
        const decoded = decodeInodeValueBlockRefs(
          blk.first_ordinal,
          blk.last_ordinal,
          toBytes(blk.body),
          wanted,
        );
        if (decoded) {
          refs.push(...decoded);
        }
      }
      return refs;
    }
    const val = decodeCanonicalValue(body);
    if (val && val.length === 31 + count * 81) {
      for (let i = 0; i < count; i++) {
        const rowOff = 31 + i * 81 + 8;
        refs.push(val.slice(rowOff + 9, rowOff + 41));
        if ((val[rowOff] & 0x80) === 0) {
          refs.push(val.slice(rowOff + 41, rowOff + 73));
        }
      }
    }
    return refs;
  }

  const val = decodeCanonicalValue(body);
  if (!val || val.length < 31) {
    return refs;
  }

  if (role === 10) {
    // FilesystemRoot: 116-byte value, LFS6FSR\0
    if (val.length === 116 && bytesEq(val, 0, "LFS6FSR\0")) {
      refs.push(val.slice(84, 116));
    }
    return refs;
  }

  if (role === 5) {
    // FileState: 93-byte value, LFS4MAP\0, tag 0x0a
    if (val.length === 93 && bytesEq(val, 0, "LFS4MAP\0") && val[10] === 0x0a) {
      refs.push(val.slice(61, 93));
    }
    return refs;
  }

  if (role === 3 || role === 4) {
    // ExtentLeaf (0x08, 40B) or ExtentBranch (0x09, 48B)
    if (!bytesEq(val, 0, "LFS4MAP\0")) {
      return refs;
    }
    const tag = val[10];
    const count = u16be(val, 13);
    if (tag === 0x08 && val.length === 31 + count * 40) {
      for (let i = 0; i < count; i++) {
        const off = 31 + i * 40;
        refs.push(val.slice(off, off + 32));
      }
    } else if (tag === 0x09 && val.length === 31 + count * 48) {
      for (let i = 0; i < count; i++) {
        const off = 31 + i * 48;
        refs.push(val.slice(off + 16, off + 48));
      }
    }
    return refs;
  }

  if (role === 9) {
    // InodeBranch: LFS6INT\0, role 8, 40B rows (8B serial + 32B child)
    if (!bytesEq(val, 0, "LFS6INT\0") || val[10] !== 8) {
      return refs;
    }
    const count = u16be(val, 13);
    if (val.length === 31 + count * 40) {
      for (let i = 0; i < count; i++) {
        const off = 31 + i * 40;
        refs.push(val.slice(off + 8, off + 40));
      }
    }
    return refs;
  }

  if (role === 8) {
    // DirectoryBranch: LFS6NSP\0, role 2
    if (!bytesEq(val, 0, "LFS6NSP\0") || val[10] !== 2) {
      return refs;
    }
    const count = u16be(val, 13);
    let cur = 31;
    for (let i = 0; i < count && cur + 2 <= val.length; i++) {
      const nameLen = u16be(val, cur);
      cur += 2 + nameLen;
      if (cur + 32 > val.length) {
        break;
      }
      refs.push(val.slice(cur, cur + 32));
      cur += 32;
    }
    return refs;
  }

  if (role === 11 || role === 12) {
    // AttributeLeaf (9) / AttributeBranch (10): LFS4MET\0
    if (!bytesEq(val, 0, "LFS4MET\0")) {
      return refs;
    }
    const rCode = val[10];
    const count = u16be(val, 13);
    let cur = 31;
    for (let i = 0; i < count && cur + 2 <= val.length; i++) {
      const domLen = u16be(val, cur);
      cur += 2 + domLen;
      if (cur + 2 > val.length) {
        break;
      }
      const keyLen = u16be(val, cur);
      cur += 2 + keyLen;
      if (rCode === 9) {
        cur += 1; // required flag
      }
      if (cur + 32 > val.length) {
        break;
      }
      refs.push(val.slice(cur, cur + 32));
      cur += 32;
    }
    return refs;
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
    const dir = parsePackDirectory(toBytes(loc.directory), loc.pack_length);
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
    return { ok: true, record: extractFramedRecord(groupBody, loc.record_number) };
  };

  const inspectSparsePayloadBase = async (loc: LocRow, maxR2: number): Promise<Uint8Array | null> => {
    const dir = parsePackDirectory(toBytes(loc.directory), loc.pack_length);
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
    // First read up to 512 bytes from group start (covers directory + header for <=100 records)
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
    if (dir.lane === "whole_file" && recHeaderSlice[0] === 1 && recHeaderSlice.length >= 33) {
      return recHeaderSlice.slice(1, 33);
    }
    if (dir.lane === "chunk" && recHeaderSlice[0] === 1 && recHeaderSlice.length >= 37) {
      return recHeaderSlice.slice(5, 37);
    }
    if (dir.lane === "singleton" && recHeaderSlice[0] === 1 && recHeaderSlice.length >= 41) {
      return recHeaderSlice.slice(9, 41);
    }
    return null;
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

    // Reconstruct ordinary object (including delta chain if tag === 1)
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
        body = applyPooledDelta(body, step.instructions!, step.count!, step.outputLength!);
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

    // Mark processed items state = 1 using chunked IN clauses (<= 90 params)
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
