import { deriveAncestorsForBatch, ObjectPublishCandidate } from "./ancestors";
import { appendChange } from "./changelog";
import {
  insertRowsChunked,
  MAX_BOUND_PARAMS,
  MAX_PUBLICATION_BYTES,
  MAX_PUBLICATION_ROWS,
  selectByKeysChunked,
} from "./schema";
import {
  bytesEqual,
  bytesToB64,
  bytesToHex,
  ChangeEntry,
  PublicationInput,
  requireB64Bytes,
  requireHexBytes,
  requireInt,
  StoreHttpError,
  toBytes,
  toOptSqlBlob,
  toSqlBlob,
} from "./types";

const PACK_MAGIC = [0x4c, 0x46, 0x50, 0x41, 0x43, 0x4b, 0x00, 0x00];
const PACK_LIMIT = 262_144;
const SINGLETON_PACK_LIMIT = 16_781_312;
const CANONICAL_LIMIT = 16_777_216;
const GROUP_COUNT_LIMIT = 256;
const RECORD_COUNT_LIMIT = 8_191;

const ORDINARY_VERSIONS = new Set([9, 19, 24, 26]);
const CHUNK_VERSIONS = new Set([10, 15, 20, 25]);
const WHOLE_FILE_VERSIONS = new Set([11, 14, 17, 18, 23]);
const SINGLETON_VERSIONS = new Set([13, 16]);
const SIZED_VERSIONS = new Set([23, 24, 25, 26]);
const TIGHT_VERSIONS = new Set([18, 19, 20]);

function validatePackDirectory(
  directory: Uint8Array,
  length: number,
  domain: number,
): void {
  if (domain !== 0 && domain !== 1) {
    throw new StoreHttpError(400, "malformed", "invalid pack domain");
  }
  if (length < 32 || length > SINGLETON_PACK_LIMIT) {
    throw new StoreHttpError(400, "malformed", "pack length out of bounds");
  }
  if (domain === 0 && length > PACK_LIMIT) {
    throw new StoreHttpError(400, "malformed", "metadata pack exceeds 256 KiB");
  }
  if (directory.length < 24 || directory.length > length) {
    throw new StoreHttpError(400, "malformed", "pack directory length invalid");
  }
  for (let i = 0; i < 8; i++) {
    if (directory[i] !== PACK_MAGIC[i]) {
      throw new StoreHttpError(400, "malformed", "invalid pack magic");
    }
  }
  const view = new DataView(directory.buffer, directory.byteOffset, 24);
  const version = view.getUint32(8, true);
  const groupCount = view.getUint32(12, true);
  const used = view.getUint32(16, true);
  const reserved = view.getUint32(20, true);
  if (reserved !== 0 || used !== length) {
    throw new StoreHttpError(400, "malformed", "invalid pack header length or reserved field");
  }

  let expectedDomain = -1;
  let entryLen = 16;
  let maxGroups = GROUP_COUNT_LIMIT;
  let isSingleton = false;

  if (ORDINARY_VERSIONS.has(version)) {
    expectedDomain = 0;
    maxGroups = TIGHT_VERSIONS.has(version) || SIZED_VERSIONS.has(version) ? 16 : 256;
  } else if (CHUNK_VERSIONS.has(version)) {
    expectedDomain = 1;
    maxGroups = TIGHT_VERSIONS.has(version) || SIZED_VERSIONS.has(version) ? 16 : 256;
  } else if (WHOLE_FILE_VERSIONS.has(version)) {
    expectedDomain = 1;
    entryLen = 4;
    maxGroups = TIGHT_VERSIONS.has(version) || SIZED_VERSIONS.has(version) ? 16 : 256;
  } else if (SINGLETON_VERSIONS.has(version)) {
    expectedDomain = 1;
    maxGroups = 1;
    isSingleton = true;
  } else {
    throw new StoreHttpError(400, "malformed", `unsupported pack framing version ${version}`);
  }

  if (expectedDomain !== domain) {
    throw new StoreHttpError(400, "malformed", "pack lane does not match domain");
  }
  if (groupCount < 1 || groupCount > maxGroups) {
    throw new StoreHttpError(400, "malformed", "invalid pack group count");
  }
  if (isSingleton && groupCount !== 1) {
    throw new StoreHttpError(400, "malformed", "singleton pack group count must be 1");
  }
  if (!isSingleton && length > PACK_LIMIT) {
    throw new StoreHttpError(400, "malformed", "non-singleton pack exceeds 256 KiB");
  }

  const slots = SIZED_VERSIONS.has(version) ? groupCount : maxGroups;
  const bodyOffset = 24 + entryLen * slots;
  if (directory.length < bodyOffset || length < bodyOffset + 1) {
    throw new StoreHttpError(400, "malformed", "pack directory truncated");
  }
}

export interface ParsedPackRow {
  packId: number;
  domain: number;
  digest: Uint8Array;
  digestHex: string;
  length: number;
  directory: Uint8Array;
  directoryB64: string;
}

export interface ParsedInodeValueRow {
  firstOrdinal: number;
  lastOrdinal: number;
  body: Uint8Array;
  bodyB64: string;
}

export interface ParsedSignatureRow {
  slot: number;
  stamp: number;
  objectId: Uint8Array;
  objectHex: string;
  signature: Uint8Array;
  signatureHex: string;
}

export interface ValidatedPublication {
  packs: ParsedPackRow[];
  objects: ObjectPublishCandidate[];
  inodeValues: ParsedInodeValueRow[];
  signatures: ParsedSignatureRow[];
  releaseOrdinals: { first: number; count: number } | null;
}

export function validatePublicationInput(raw: PublicationInput): ValidatedPublication {
  const rowCount =
    raw.packs.length +
    raw.objects.length +
    raw.inode_values.length +
    raw.signatures.length +
    (raw.release_ordinals ? 1 : 0);
  if (rowCount > MAX_PUBLICATION_ROWS) {
    throw new StoreHttpError(
      400,
      "malformed",
      `publication row count ${rowCount} exceeds ${MAX_PUBLICATION_ROWS}`,
    );
  }

  const seenPackIds = new Set<number>();
  const packs: ParsedPackRow[] = [];
  let physicalBytes = 0;

  for (const p of raw.packs) {
    const packId = requireInt(p.pack_id, "pack_id");
    const domain = requireInt(p.domain, "domain");
    const length = requireInt(p.length, "length");
    if (packId <= 0 || seenPackIds.has(packId)) {
      throw new StoreHttpError(400, "malformed", "invalid or duplicate pack_id");
    }
    seenPackIds.add(packId);
    const digest = requireHexBytes(p.digest, 32, "pack.digest");
    const directory = requireB64Bytes(p.directory_b64, "pack.directory_b64");
    validatePackDirectory(directory, length, domain);
    physicalBytes += length;
    packs.push({
      packId,
      domain,
      digest,
      digestHex: bytesToHex(digest),
      length,
      directory,
      directoryB64: bytesToB64(directory),
    });
  }

  const seenObjectIds = new Set<string>();
  const objects: ObjectPublishCandidate[] = [];
  let canonicalBytes = 0;

  for (const o of raw.objects) {
    const objectId = requireHexBytes(o.object_id, 32, "object.object_id");
    const objectHex = bytesToHex(objectId);
    if (seenObjectIds.has(objectHex)) {
      throw new StoreHttpError(400, "malformed", "duplicate object_id in publication");
    }
    seenObjectIds.add(objectHex);
    const role = requireInt(o.role, "object.role");
    const canonicalLength = requireInt(o.canonical_length, "object.canonical_length");
    const packId = requireInt(o.pack_id, "object.pack_id");
    const groupNumber = requireInt(o.group_number, "object.group_number");
    const recordNumber = requireInt(o.record_number, "object.record_number");
    if (
      role < 1 ||
      role > 13 ||
      canonicalLength < 1 ||
      canonicalLength > CANONICAL_LIMIT ||
      packId <= 0 ||
      groupNumber < 0 ||
      groupNumber >= GROUP_COUNT_LIMIT ||
      recordNumber < 0 ||
      recordNumber >= RECORD_COUNT_LIMIT
    ) {
      throw new StoreHttpError(400, "malformed", "object_location field out of bounds");
    }
    const base =
      o.base !== undefined && o.base !== null
        ? requireHexBytes(o.base, 32, "object.base")
        : null;
    canonicalBytes += canonicalLength;
    objects.push({
      objectId,
      objectHex,
      role,
      canonicalLength,
      packId,
      groupNumber,
      recordNumber,
      base,
      baseHex: base ? bytesToHex(base) : null,
    });
  }

  const isSingleton =
    objects.length === 1 && packs.length === 1 && packs[0].domain === 1;
  if (!isSingleton && (canonicalBytes > MAX_PUBLICATION_BYTES || physicalBytes > MAX_PUBLICATION_BYTES)) {
    throw new StoreHttpError(
      400,
      "malformed",
      "publication exceeds 4 MiB bound",
    );
  }

  const inodeValues: ParsedInodeValueRow[] = [];
  let prevLastOrdinal = 0;
  for (const v of raw.inode_values) {
    const firstOrdinal = requireInt(v.first_ordinal, "inode_value.first_ordinal");
    const lastOrdinal = requireInt(v.last_ordinal, "inode_value.last_ordinal");
    const body = requireB64Bytes(v.body_b64, "inode_value.body_b64");
    if (
      firstOrdinal < 1 ||
      firstOrdinal > 4_294_967_295 ||
      lastOrdinal < firstOrdinal ||
      lastOrdinal > 4_294_967_295 ||
      lastOrdinal - firstOrdinal >= 255 ||
      body.length < 9 ||
      body.length > 4000
    ) {
      throw new StoreHttpError(400, "malformed", "inode_value_block out of bounds");
    }
    if (firstOrdinal <= prevLastOrdinal) {
      throw new StoreHttpError(400, "malformed", "inode_value_block ordinals must be strictly ascending");
    }
    prevLastOrdinal = lastOrdinal;
    inodeValues.push({
      firstOrdinal,
      lastOrdinal,
      body,
      bodyB64: bytesToB64(body),
    });
  }

  const seenSlots = new Set<number>();
  const signatures: ParsedSignatureRow[] = [];
  for (const s of raw.signatures) {
    const slot = requireInt(s.slot, "signature.slot");
    const stamp = requireInt(s.stamp, "signature.stamp");
    if (
      seenSlots.has(slot) ||
      slot < 0 ||
      slot >= 8192 ||
      stamp <= 0 ||
      (stamp - 1) % 8192 !== slot
    ) {
      throw new StoreHttpError(400, "malformed", "invalid content_signature slot or stamp");
    }
    seenSlots.add(slot);
    const objectId = requireHexBytes(s.object_id, 32, "signature.object_id");
    const signature = requireHexBytes(s.signature, 32, "signature.signature");
    signatures.push({
      slot,
      stamp,
      objectId,
      objectHex: bytesToHex(objectId),
      signature,
      signatureHex: bytesToHex(signature),
    });
  }

  let releaseOrdinals: { first: number; count: number } | null = null;
  if (raw.release_ordinals) {
    const first = requireInt(raw.release_ordinals.first, "release_ordinals.first");
    const count = requireInt(raw.release_ordinals.count, "release_ordinals.count");
    if (first < 1 || count < 0 || count > 131_072 || first + count > 4_294_967_296) {
      throw new StoreHttpError(400, "malformed", "release_ordinals out of bounds");
    }
    releaseOrdinals = { first, count };
  }

  return {
    packs,
    objects,
    inodeValues,
    signatures,
    releaseOrdinals,
  };
}

export interface AppliedPublication {
  lost: string[];
  insertedCount: number;
  changeEntry: ChangeEntry | null;
  payload: Record<string, unknown>;
}

function checkInodeValueOverlapChunked(
  sql: SqlStorage,
  blocks: readonly ParsedInodeValueRow[],
): void {
  const ranges: Array<{ firstOrdinal: number; lastOrdinal: number }> = [];
  for (const block of blocks) {
    const prev = ranges[ranges.length - 1];
    if (prev && block.firstOrdinal === prev.lastOrdinal + 1) {
      prev.lastOrdinal = block.lastOrdinal;
    } else {
      ranges.push({ firstOrdinal: block.firstOrdinal, lastOrdinal: block.lastOrdinal });
    }
  }
  const rangesPerChunk = Math.max(1, Math.floor(MAX_BOUND_PARAMS / 3));
  for (let start = 0; start < ranges.length; start += rangesPerChunk) {
    const slice = ranges.slice(start, start + rangesPerChunk);
    const params: SqlStorageValue[] = [];
    const tuples: string[] = [];
    for (const r of slice) {
      tuples.push("(?, ?, ?)");
      params.push(Math.max(1, r.firstOrdinal - 254), r.lastOrdinal, r.firstOrdinal);
    }
    const query = `WITH ranges(lo, hi, req) AS (VALUES ${tuples.join(",")})
      SELECT 1 FROM ranges r
      JOIN inode_value_block b
        ON b.first_ordinal BETWEEN r.lo AND r.hi AND b.last_ordinal >= r.req
      LIMIT 1`;
    if (sql.exec<{ 1: number }>(query, ...params).toArray().length > 0) {
      throw new StoreHttpError(409, "integrity", "inode_value_block ordinal overlap");
    }
  }
}

export function applyValidatedPublication(
  sql: SqlStorage,
  batch: ValidatedPublication,
  nowMs: number,
  emitChange = true,
): AppliedPublication {
  const newPacks: ParsedPackRow[] = [];
  if (batch.packs.length > 0) {
    const existingPacks = selectByKeysChunked<
      number,
      { pack_id: number; domain: number; digest: ArrayBuffer; length: number; directory: ArrayBuffer }
    >(
      sql,
      (placeholders) =>
        `SELECT pack_id, domain, digest, length, directory FROM pack WHERE pack_id IN (${placeholders})`,
      batch.packs.map((p) => p.packId),
    );
    const existingPackMap = new Map<number, (typeof existingPacks)[number]>();
    for (const row of existingPacks) {
      existingPackMap.set(row.pack_id, row);
    }
    for (const p of batch.packs) {
      const existing = existingPackMap.get(p.packId);
      if (existing) {
        if (
          existing.domain !== p.domain ||
          existing.length !== p.length ||
          !bytesEqual(toBytes(existing.digest), p.digest) ||
          !bytesEqual(toBytes(existing.directory), p.directory)
        ) {
          throw new StoreHttpError(409, "integrity", `pack_id ${p.packId} conflict`);
        }
      } else {
        newPacks.push(p);
      }
    }
    insertRowsChunked(
      sql,
      "INSERT INTO pack (pack_id, domain, digest, length, directory)",
      5,
      newPacks,
      (p) => [p.packId, p.domain, toSqlBlob(p.digest), p.length, toSqlBlob(p.directory)],
    );
  }

  const { winners, lostHex } = deriveAncestorsForBatch(sql, batch.objects);

  // Verify every object's pack_id exists in pack table (either just inserted or prior).
  if (winners.length > 0) {
    const newPackSet = new Set(newPacks.map((p) => p.packId));
    const neededPackIds = Array.from(
      new Set(winners.map((w) => w.candidate.packId).filter((id) => !newPackSet.has(id))),
    );
    if (neededPackIds.length > 0) {
      const found = selectByKeysChunked<number, { pack_id: number }>(
        sql,
        (placeholders) => `SELECT pack_id FROM pack WHERE pack_id IN (${placeholders})`,
        neededPackIds,
      );
      if (found.length !== neededPackIds.length) {
        throw new StoreHttpError(409, "integrity", "object_location references missing pack");
      }
    }
    insertRowsChunked(
      sql,
      "INSERT INTO object_location (object_id, role, canonical_length, pack_id, group_number, record_number, ancestors)",
      7,
      winners,
      (w) => [
        toSqlBlob(w.candidate.objectId),
        w.candidate.role,
        w.candidate.canonicalLength,
        w.candidate.packId,
        w.candidate.groupNumber,
        w.candidate.recordNumber,
        toOptSqlBlob(w.ancestors),
      ],
    );
  }

  if (batch.inodeValues.length > 0) {
    checkInodeValueOverlapChunked(sql, batch.inodeValues);
    insertRowsChunked(
      sql,
      "INSERT INTO inode_value_block (first_ordinal, last_ordinal, body)",
      3,
      batch.inodeValues,
      (b) => [b.firstOrdinal, b.lastOrdinal, toSqlBlob(b.body)],
    );
  }

  if (batch.signatures.length > 0) {
    const winnerSet = new Set(winners.map((w) => w.candidate.objectHex));
    const lostSet = new Set(lostHex);
    const missingFromBatch = batch.signatures
      .filter((s) => !winnerSet.has(s.objectHex) && !lostSet.has(s.objectHex))
      .map((s) => s.objectId);
    if (missingFromBatch.length > 0) {
      const uniqueIds: Uint8Array[] = [];
      const seen = new Set<string>();
      for (const id of missingFromBatch) {
        const h = bytesToHex(id);
        if (!seen.has(h)) {
          seen.add(h);
          uniqueIds.push(id);
        }
      }
      const found = selectByKeysChunked<ArrayBuffer, { object_id: ArrayBuffer }>(
        sql,
        (placeholders) =>
          `SELECT object_id FROM object_location WHERE object_id IN (${placeholders})`,
        uniqueIds.map(toSqlBlob),
      );
      if (found.length !== uniqueIds.length) {
        throw new StoreHttpError(409, "integrity", "content_signature references unknown object");
      }
    }
    insertRowsChunked(
      sql,
      "INSERT INTO content_signature (slot, stamp, object_id, signature)",
      4,
      batch.signatures,
      (s) => [s.slot, s.stamp, toSqlBlob(s.objectId), toSqlBlob(s.signature)],
      "ON CONFLICT(slot) DO UPDATE SET stamp=excluded.stamp, object_id=excluded.object_id, signature=excluded.signature WHERE excluded.stamp>=content_signature.stamp",
    );
  }

  let releasedOrdinalsPayload: { first: number; count: number } | null = null;
  if (batch.releaseOrdinals && batch.releaseOrdinals.count > 0) {
    const { first, count } = batch.releaseOrdinals;
    const updated = sql
      .exec<{ next_ordinal: number }>(
        "UPDATE store_policy SET next_ordinal = ? WHERE id = 1 AND next_ordinal = ? RETURNING next_ordinal",
        first,
        first + count,
      )
      .toArray();
    if (updated.length === 1) {
      releasedOrdinalsPayload = { first, count };
    }
  }

  let canonicalAdded = 0;
  for (const w of winners) {
    canonicalAdded += w.candidate.canonicalLength;
  }
  let storedAdded = 0;
  let metadataAdded = 0;
  for (const p of newPacks) {
    storedAdded += p.length;
    if (p.domain === 0) {
      metadataAdded += p.length;
    }
  }
  if (canonicalAdded !== 0 || storedAdded !== 0 || metadataAdded !== 0) {
    sql.exec(
      "UPDATE store_totals SET canonical = canonical + ?, stored = stored + ?, metadata = metadata + ? WHERE id = 1",
      canonicalAdded,
      storedAdded,
      metadataAdded,
    );
  }

  const changePayload: Record<string, unknown> = {
    packs: newPacks.map((p) => ({
      pack_id: p.packId,
      domain: p.domain,
      digest: p.digestHex,
      length: p.length,
      directory_b64: p.directoryB64,
    })),
    objects: winners.map((w) => ({
      object_id: w.candidate.objectHex,
      role: w.candidate.role,
      canonical_length: w.candidate.canonicalLength,
      pack_id: w.candidate.packId,
      group_number: w.candidate.groupNumber,
      record_number: w.candidate.recordNumber,
      ancestors_b64: w.ancestors ? bytesToB64(w.ancestors) : null,
    })),
    inode_values: batch.inodeValues.map((v) => ({
      first_ordinal: v.firstOrdinal,
      last_ordinal: v.lastOrdinal,
      body_b64: v.bodyB64,
    })),
    signatures: batch.signatures.map((s) => ({
      slot: s.slot,
      stamp: s.stamp,
      object_id: s.objectHex,
      signature: s.signatureHex,
    })),
    release_ordinals: releasedOrdinalsPayload,
  };
  if (emitChange) {
    changePayload.totals_delta = {
      canonical: canonicalAdded,
      stored: storedAdded,
      metadata: metadataAdded,
    };
  }

  const hasMutation =
    newPacks.length > 0 ||
    winners.length > 0 ||
    batch.inodeValues.length > 0 ||
    batch.signatures.length > 0 ||
    releasedOrdinalsPayload !== null;

  const changeEntry =
    emitChange && hasMutation ? appendChange(sql, "publish", changePayload, nowMs) : null;

  return {
    lost: lostHex,
    insertedCount: winners.length,
    changeEntry,
    payload: changePayload,
  };
}
