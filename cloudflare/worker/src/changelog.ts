import { getCfStoreMeta, getHistoryMeta } from "./schema";
import { ChangeEntry, StoreHttpError, toBytes } from "./types";

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

export const MAX_SYNC_LIMIT = 512;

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

export function readSyncPage(
  sql: SqlStorage,
  afterSeq: number,
  rawLimit: number,
): SyncPageResult {
  if (!Number.isInteger(afterSeq) || afterSeq < 0) {
    throw new StoreHttpError(400, "invalid_input", "after_seq must be a non-negative integer");
  }
  const limit = Math.max(1, Math.min(MAX_SYNC_LIMIT, rawLimit));
  const cfMeta = getCfStoreMeta(sql);
  const historyMeta = getHistoryMeta(sql);
  if (!cfMeta || !historyMeta) {
    throw new StoreHttpError(404, "not_found", "store is not initialized", {
      uninitialized: true,
    });
  }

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

  const hasMore = rows.length > limit;
  const pageRows = hasMore ? rows.slice(0, limit) : rows;
  const entries: ChangeEntry[] = pageRows.map((row) => ({
    seq: row.seq,
    kind: row.kind,
    payload: JSON.parse(TEXT_DECODER.decode(toBytes(row.payload))) as Record<string, unknown>,
    created_ms: row.created_ms,
  }));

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
