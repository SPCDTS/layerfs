import { CfStoreMeta, getCfStoreMeta, getStoreMetaPair, HistoryMetaRow } from "./schema";
import { ChangeEntry, StoreHttpError, toBytes } from "./types";

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

export const MAX_SYNC_LIMIT = 512;
export const DEFAULT_INLINE_SYNC_LIMIT = 256;
export const MAX_INLINE_SYNC_BYTES = 2 * 1024 * 1024;
export const MAX_SYNC_PAGE_BYTES = 4 * 1024 * 1024;

export function nextChangeSeq(sql: SqlStorage): number {
  const row = sql
    .exec<{ head_seq: number; seq_hw: number | null; max_seq: number | null }>(
      `SELECT (SELECT head_seq FROM cf_store_meta WHERE id = 1) AS head_seq,
              (SELECT seq FROM sqlite_sequence WHERE name = 'change_log') AS seq_hw,
              (SELECT MAX(seq) FROM change_log) AS max_seq`,
    )
    .one();
  return Math.max(row.head_seq, row.seq_hw ?? 0, row.max_seq ?? 0) + 1;
}

export function appendChange(
  sql: SqlStorage,
  kind: string,
  payload: Record<string, unknown>,
  nowMs: number,
): ChangeEntry {
  const encoded = TEXT_ENCODER.encode(JSON.stringify(payload));
  const inserted = sql
    .exec<{ seq: number }>(
      "INSERT INTO change_log (kind, payload, created_ms) VALUES (?, ?, ?) RETURNING seq",
      kind,
      encoded,
      nowMs,
    )
    .one();
  const seq = inserted.seq;
  sql.exec("UPDATE cf_store_meta SET head_seq = ? WHERE id = 1", seq);
  return {
    seq,
    kind,
    payload,
    created_ms: nowMs,
  };
}

export interface SyncPageResult {
  head_seq: number;
  incarnation: number;
  snapshot_seq: number;
  snapshot_key: string | null;
  compacted_seq: number;
  min_seq: number;
  reset_required: boolean;
  entries: ChangeEntry[];
  has_more: boolean;
}

export function readSyncPageWithMeta(
  sql: SqlStorage,
  cfMeta: CfStoreMeta,
  historyMeta: HistoryMetaRow,
  afterSeq: number,
  rawLimit: number,
  maxInlineBytes: number | null = null,
  alwaysIncludeFirst = false,
): SyncPageResult {
  if (!Number.isInteger(afterSeq) || afterSeq < 0) {
    throw new StoreHttpError(400, "invalid_input", "after_seq must be a non-negative integer");
  }
  const limit = Math.max(1, Math.min(MAX_SYNC_LIMIT, rawLimit));

  const minRow = sql
    .exec<{ min_seq: number | null }>("SELECT MIN(seq) AS min_seq FROM change_log")
    .one();
  const effectiveFloor =
    minRow.min_seq !== null
      ? Math.max(cfMeta.compacted_seq, minRow.min_seq - 1)
      : cfMeta.compacted_seq;

  if (afterSeq < effectiveFloor) {
    return {
      head_seq: cfMeta.head_seq,
      incarnation: historyMeta.catalog_incarnation,
      snapshot_seq: cfMeta.snapshot_seq,
      snapshot_key: cfMeta.snapshot_key,
      compacted_seq: cfMeta.compacted_seq,
      min_seq: effectiveFloor + 1,
      reset_required: true,
      entries: [],
      has_more: false,
    };
  }

  const rows = sql
    .exec<{
      seq: number;
      kind: string;
      payload: ArrayBuffer;
      created_ms: number;
    }>(
      "SELECT seq, kind, payload, created_ms FROM change_log WHERE seq > ? ORDER BY seq ASC LIMIT ?",
      afterSeq,
      limit + 1,
    )
    .toArray();

  let hasMore = rows.length > limit;
  const candidateRows = hasMore ? rows.slice(0, limit) : rows;
  const entries: ChangeEntry[] = [];
  let totalBytes = 0;

  for (const row of candidateRows) {
    const payloadBytes = toBytes(row.payload);
    if (maxInlineBytes !== null) {
      const approxBytes = payloadBytes.byteLength + 128;
      if (
        (!alwaysIncludeFirst || entries.length > 0) &&
        totalBytes + approxBytes > maxInlineBytes
      ) {
        hasMore = true;
        break;
      }
      totalBytes += approxBytes;
    }
    entries.push({
      seq: row.seq,
      kind: row.kind,
      payload: JSON.parse(TEXT_DECODER.decode(payloadBytes)) as Record<string, unknown>,
      created_ms: row.created_ms,
    });
  }

  return {
    head_seq: cfMeta.head_seq,
    incarnation: historyMeta.catalog_incarnation,
    snapshot_seq: cfMeta.snapshot_seq,
    snapshot_key: cfMeta.snapshot_key,
    compacted_seq: cfMeta.compacted_seq,
    min_seq: effectiveFloor + 1,
    reset_required: false,
    entries,
    has_more: hasMore,
  };
}

export interface RawSyncPageResult {
  head_seq: number;
  incarnation: number;
  body: Uint8Array;
}

const COMMA_BYTES = TEXT_ENCODER.encode(",");
const ENTRIES_CLOSE_TRUE = TEXT_ENCODER.encode('],"has_more":true}');
const ENTRIES_CLOSE_FALSE = TEXT_ENCODER.encode('],"has_more":false}');
const CREATED_MS_PREFIX = TEXT_ENCODER.encode(',"created_ms":');
const ENTRY_CLOSE = TEXT_ENCODER.encode("}");

function concatBytes(chunks: readonly Uint8Array[], totalLen: number): Uint8Array {
  const out = new Uint8Array(totalLen);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}

/**
 * Reads a byte-bounded `/v1/sync` page (default `MAX_SYNC_PAGE_BYTES = 4 MiB`,
 * always including at least 1 entry so single large entries never stall) by
 * splicing raw UTF-8 `change_log.payload` bytes without `JSON.parse`/`JSON.stringify`.
 */
export function readSyncPageRaw(
  sql: SqlStorage,
  afterSeq: number,
  rawLimit: number,
  maxBytes: number = MAX_SYNC_PAGE_BYTES,
): RawSyncPageResult {
  const metaPair = getStoreMetaPair(sql);
  if (!metaPair) {
    throw new StoreHttpError(404, "not_found", "store is not initialized", {
      uninitialized: true,
    });
  }
  const { cfMeta, historyMeta } = metaPair;
  if (!Number.isInteger(afterSeq) || afterSeq < 0) {
    throw new StoreHttpError(400, "invalid_input", "after_seq must be a non-negative integer");
  }
  const limit = Math.max(1, Math.min(MAX_SYNC_LIMIT, rawLimit));

  const minRow = sql
    .exec<{ min_seq: number | null }>("SELECT MIN(seq) AS min_seq FROM change_log")
    .one();
  const effectiveFloor =
    minRow.min_seq !== null
      ? Math.max(cfMeta.compacted_seq, minRow.min_seq - 1)
      : cfMeta.compacted_seq;

  if (afterSeq < effectiveFloor) {
    const body = TEXT_ENCODER.encode(
      JSON.stringify({
        head_seq: cfMeta.head_seq,
        incarnation: historyMeta.catalog_incarnation,
        snapshot_seq: cfMeta.snapshot_seq,
        snapshot_key: cfMeta.snapshot_key,
        compacted_seq: cfMeta.compacted_seq,
        min_seq: effectiveFloor + 1,
        reset_required: true,
        entries: [],
        has_more: false,
      }),
    );
    return {
      head_seq: cfMeta.head_seq,
      incarnation: historyMeta.catalog_incarnation,
      body,
    };
  }

  const rows = sql
    .exec<{
      seq: number;
      kind: string;
      payload: ArrayBuffer;
      created_ms: number;
    }>(
      "SELECT seq, kind, payload, created_ms FROM change_log WHERE seq > ? ORDER BY seq ASC LIMIT ?",
      afterSeq,
      limit + 1,
    )
    .toArray();

  let hasMore = rows.length > limit;
  const candidateRows = hasMore ? rows.slice(0, limit) : rows;
  const headerBase = JSON.stringify({
    head_seq: cfMeta.head_seq,
    incarnation: historyMeta.catalog_incarnation,
    snapshot_seq: cfMeta.snapshot_seq,
    snapshot_key: cfMeta.snapshot_key,
    compacted_seq: cfMeta.compacted_seq,
    min_seq: effectiveFloor + 1,
    reset_required: false,
  });
  const headerBytes = TEXT_ENCODER.encode(`${headerBase.slice(0, -1)},"entries":[`);

  const chunks: Uint8Array[] = [headerBytes];
  let outLen = headerBytes.byteLength;
  let payloadBudgetUsed = 0;
  let included = 0;

  for (const row of candidateRows) {
    const payloadBytes = toBytes(row.payload);
    const approxBytes = payloadBytes.byteLength + 128;
    if (included > 0 && payloadBudgetUsed + approxBytes > maxBytes) {
      hasMore = true;
      break;
    }
    if (included > 0) {
      chunks.push(COMMA_BYTES);
      outLen += COMMA_BYTES.byteLength;
    }
    const prefix = TEXT_ENCODER.encode(`{"seq":${row.seq},"kind":${JSON.stringify(row.kind)},"payload":`);
    const createdBytes = TEXT_ENCODER.encode(String(row.created_ms));
    chunks.push(prefix, payloadBytes, CREATED_MS_PREFIX, createdBytes, ENTRY_CLOSE);
    outLen +=
      prefix.byteLength +
      payloadBytes.byteLength +
      CREATED_MS_PREFIX.byteLength +
      createdBytes.byteLength +
      ENTRY_CLOSE.byteLength;
    payloadBudgetUsed += approxBytes;
    included += 1;
  }

  const trailer = hasMore ? ENTRIES_CLOSE_TRUE : ENTRIES_CLOSE_FALSE;
  chunks.push(trailer);
  outLen += trailer.byteLength;

  return {
    head_seq: cfMeta.head_seq,
    incarnation: historyMeta.catalog_incarnation,
    body: concatBytes(chunks, outLen),
  };
}

export function readSyncPage(
  sql: SqlStorage,
  afterSeq: number,
  rawLimit: number,
): SyncPageResult {
  const metaPair = getStoreMetaPair(sql);
  if (!metaPair) {
    throw new StoreHttpError(404, "not_found", "store is not initialized", {
      uninitialized: true,
    });
  }
  return readSyncPageWithMeta(
    sql,
    metaPair.cfMeta,
    metaPair.historyMeta,
    afterSeq,
    rawLimit,
    MAX_SYNC_PAGE_BYTES,
    true,
  );
}

export function compactChangeLog(sql: SqlStorage, upToSeq: number): number {
  const cfMeta = getCfStoreMeta(sql);
  if (!cfMeta) {
    throw new StoreHttpError(404, "not_found", "store is not initialized", {
      uninitialized: true,
    });
  }
  const boundedSeq = Math.min(upToSeq, cfMeta.snapshot_seq);
  if (boundedSeq <= cfMeta.compacted_seq) {
    return 0;
  }
  const deleted = sql
    .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM change_log WHERE seq <= ?", boundedSeq)
    .one().cnt;
  sql.exec("DELETE FROM change_log WHERE seq <= ?", boundedSeq);
  sql.exec("UPDATE cf_store_meta SET compacted_seq = ? WHERE id = 1", boundedSeq);
  return deleted;
}
