import { selectByKeysChunked } from "./schema";
import { StoreHttpError, bytesToHex, toBytes, toOptBytes, toSqlBlob } from "./types";

export const MAX_ANCESTORS_BYTES = 850;
export const MAX_ANCESTOR_DEPTH = 64;

export interface AncestorEntry {
  packId: number;
  groupNumber: number;
  recordNumber: number;
  canonicalLength: number;
}

export function zigzag64(delta: bigint): bigint {
  return BigInt.asUintN(64, (delta << 1n) ^ (delta >> 63n));
}

export function unzigzag64(z: bigint): bigint {
  const u = BigInt.asUintN(64, z);
  return BigInt.asIntN(64, (u >> 1n) ^ -(u & 1n));
}

export function encodeVarint(v: bigint): Uint8Array {
  let rem = BigInt.asUintN(64, v);
  const bytes: number[] = [];
  while (rem >= 0x80n) {
    bytes.push(Number((rem & 0x7fn) | 0x80n));
    rem >>= 7n;
  }
  bytes.push(Number(rem));
  return new Uint8Array(bytes);
}

export function encodeAncestorEntry(
  zigzagDelta: bigint,
  groupNumber: number,
  recordNumber: number,
  lenLessOne: number,
): Uint8Array {
  const zBytes = encodeVarint(zigzagDelta);
  const rBytes = encodeVarint(BigInt(recordNumber));
  const lBytes = encodeVarint(BigInt(lenLessOne));
  const out = new Uint8Array(zBytes.length + 1 + rBytes.length + lBytes.length);
  let pos = 0;
  out.set(zBytes, pos);
  pos += zBytes.length;
  out[pos] = groupNumber & 0xff;
  pos += 1;
  out.set(rBytes, pos);
  pos += rBytes.length;
  out.set(lBytes, pos);
  return out;
}

function readVarint(list: Uint8Array, state: { at: number }): bigint | null {
  let value = 0n;
  for (let shift = 0n; shift < 64n; shift += 7n) {
    if (state.at >= list.length) {
      return null;
    }
    const byte = list[state.at++];
    const bits = BigInt(byte & 0x7f);
    if (shift === 63n && bits > 1n) {
      return null;
    }
    value |= bits << shift;
    if (byte < 0x80) {
      return value;
    }
  }
  return null;
}

export function decodeAncestors(ownPackId: number, list: Uint8Array): AncestorEntry[] | null {
  const state = { at: 0 };
  let previous = BigInt(ownPackId);
  const out: AncestorEntry[] = [];
  while (state.at < list.length) {
    const z = readVarint(list, state);
    if (z === null || state.at >= list.length) {
      return null;
    }
    const delta = unzigzag64(z);
    const packIdBig = previous + delta;
    if (packIdBig <= 0n || packIdBig > BigInt(Number.MAX_SAFE_INTEGER)) {
      return null;
    }
    const groupNumber = list[state.at++];
    const rec = readVarint(list, state);
    const lenMinusOne = readVarint(list, state);
    if (rec === null || lenMinusOne === null) {
      return null;
    }
    const recordNumber = Number(rec);
    const canonicalLength = Number(lenMinusOne) + 1;
    if (
      recordNumber < 0 ||
      recordNumber > 8190 ||
      canonicalLength < 1 ||
      canonicalLength > 16_777_216
    ) {
      return null;
    }
    out.push({
      packId: Number(packIdBig),
      groupNumber,
      recordNumber,
      canonicalLength,
    });
    previous = packIdBig;
  }
  return out;
}

export interface ObjectPublishCandidate {
  objectId: Uint8Array;
  objectHex: string;
  role: number;
  canonicalLength: number;
  packId: number;
  groupNumber: number;
  recordNumber: number;
  base: Uint8Array | null;
  baseHex: string | null;
}

interface StoredLocationRow {
  objectIdHex: string;
  packId: number;
  groupNumber: number;
  recordNumber: number;
  canonicalLength: number;
  ancestors: Uint8Array | null;
}

export interface DerivedObjectRow {
  candidate: ObjectPublishCandidate;
  ancestors: Uint8Array | null;
}

export function deriveAncestorsForBatch(
  sql: SqlStorage,
  candidates: readonly ObjectPublishCandidate[],
): { winners: DerivedObjectRow[]; lostHex: string[] } {
  if (candidates.length === 0) {
    return { winners: [], lostHex: [] };
  }

  const probeHexes = new Set<string>();
  const probeBlobs: Uint8Array[] = [];
  for (const c of candidates) {
    if (!probeHexes.has(c.objectHex)) {
      probeHexes.add(c.objectHex);
      probeBlobs.push(c.objectId);
    }
    if (c.base && c.baseHex && !probeHexes.has(c.baseHex)) {
      probeHexes.add(c.baseHex);
      probeBlobs.push(c.base);
    }
  }

  const existingMap = new Map<string, StoredLocationRow>();
  const existingRows = selectByKeysChunked<
    ArrayBuffer,
    {
      object_id: ArrayBuffer;
      pack_id: number;
      group_number: number;
      record_number: number;
      canonical_length: number;
      ancestors: ArrayBuffer | null;
    }
  >(
    sql,
    (placeholders) =>
      `SELECT object_id, pack_id, group_number, record_number, canonical_length, ancestors FROM object_location WHERE object_id IN (${placeholders})`,
    probeBlobs.map(toSqlBlob),
  );

  for (const row of existingRows) {
    const idBytes = toBytes(row.object_id);
    const hex = bytesToHex(idBytes);
    existingMap.set(hex, {
      objectIdHex: hex,
      packId: row.pack_id,
      groupNumber: row.group_number,
      recordNumber: row.record_number,
      canonicalLength: row.canonical_length,
      ancestors: toOptBytes(row.ancestors),
    });
  }

  const lostHex: string[] = [];
  const survivingByHex = new Map<string, ObjectPublishCandidate>();
  const survivingOrder: ObjectPublishCandidate[] = [];

  for (const c of candidates) {
    if (existingMap.has(c.objectHex)) {
      lostHex.push(c.objectHex);
    } else if (!survivingByHex.has(c.objectHex)) {
      survivingByHex.set(c.objectHex, c);
      survivingOrder.push(c);
    } else {
      throw new StoreHttpError(400, "malformed", "duplicate object_id in publication");
    }
  }

  const resolvedAncestors = new Map<string, Uint8Array | null>();
  const visiting = new Set<string>();

  function resolveForSurviving(objHex: string, depth: number): Uint8Array | null {
    if (resolvedAncestors.has(objHex)) {
      return resolvedAncestors.get(objHex)!;
    }
    if (depth >= MAX_ANCESTOR_DEPTH || visiting.has(objHex)) {
      return null;
    }
    const self = survivingByHex.get(objHex);
    if (!self) {
      return null;
    }
    if (!self.baseHex) {
      const empty = new Uint8Array(0);
      resolvedAncestors.set(objHex, empty);
      return empty;
    }

    let baseLoc: StoredLocationRow | null = existingMap.get(self.baseHex) ?? null;
    let baseAncestors: Uint8Array | null = null;

    if (baseLoc) {
      baseAncestors = baseLoc.ancestors;
    } else {
      const inBatchBase = survivingByHex.get(self.baseHex);
      if (!inBatchBase) {
        resolvedAncestors.set(objHex, null);
        return null;
      }
      visiting.add(objHex);
      baseAncestors = resolveForSurviving(self.baseHex, depth + 1);
      visiting.delete(objHex);
      baseLoc = {
        objectIdHex: inBatchBase.objectHex,
        packId: inBatchBase.packId,
        groupNumber: inBatchBase.groupNumber,
        recordNumber: inBatchBase.recordNumber,
        canonicalLength: inBatchBase.canonicalLength,
        ancestors: baseAncestors,
      };
    }

    if (baseAncestors === null) {
      resolvedAncestors.set(objHex, null);
      return null;
    }

    const delta = BigInt(baseLoc.packId) - BigInt(self.packId);
    const entry = encodeAncestorEntry(
      zigzag64(delta),
      baseLoc.groupNumber,
      baseLoc.recordNumber,
      baseLoc.canonicalLength - 1,
    );
    const totalLen = entry.length + baseAncestors.length;
    if (totalLen > MAX_ANCESTORS_BYTES) {
      resolvedAncestors.set(objHex, null);
      return null;
    }
    const combined = new Uint8Array(totalLen);
    combined.set(entry, 0);
    combined.set(baseAncestors, entry.length);
    resolvedAncestors.set(objHex, combined);
    return combined;
  }

  const winners: DerivedObjectRow[] = [];
  for (const c of survivingOrder) {
    const ancestors = resolveForSurviving(c.objectHex, 0);
    winners.push({ candidate: c, ancestors });
  }

  return { winners, lostHex };
}
