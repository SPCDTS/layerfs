import { selectByKeysChunked } from "./schema";
import { bytesToHex, StoreHttpError, toBytes, toOptBytes, toSqlBlob } from "./types";
import { WasmAncestorEntry, wasmDecodeAncestors, wasmEncodeAncestorStep } from "./wasm";

export const MAX_ANCESTORS_BYTES = 850;
export const MAX_ANCESTOR_DEPTH = 64;

export type AncestorEntry = WasmAncestorEntry;

export function decodeAncestors(ownPackId: number, list: Uint8Array): AncestorEntry[] | null {
  return wasmDecodeAncestors(ownPackId, list);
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

    const combined = wasmEncodeAncestorStep(
      self.packId,
      baseLoc.packId,
      baseLoc.groupNumber,
      baseLoc.recordNumber,
      baseLoc.canonicalLength,
      baseAncestors,
    );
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
