import { insertRowsChunked, requireInitialized, selectByKeysChunked } from "./schema";
import {
  asRecord,
  BindingHintBlockInput,
  bytesToB64,
  bytesToHex,
  CommitMetaInput,
  optionalHexBytes,
  optionalInt,
  requireB64Bytes,
  requireHexBytes,
  requireInt,
  StoreHttpError,
  toBytes,
  toOptBytes,
  toSqlBlob,
} from "./types";

const VIA_DEFAULT_NAMES: Record<number, string> = {
  1: "Workspace",
  2: "Files",
  3: "Merge",
};

export function parseAndCheckCommitMeta(rawMeta: unknown): {
  via: number;
  message: string;
  author: string | null;
  mergedFrom: Uint8Array | null;
  lww: Uint8Array;
  logical: number;
  newCanonical: number;
  newStored: number;
  newMetadata: number;
  displaced: Uint8Array | null;
  attempt: Uint8Array | null;
  timeMs: number | null;
} {
  const m = asRecord(rawMeta, "meta") as unknown as CommitMetaInput & Record<string, unknown>;
  const via = requireInt(m.via, "meta.via");
  if (via !== 1 && via !== 2 && via !== 3) {
    throw new StoreHttpError(400, "invalid_input", "meta.via must be 1, 2, or 3");
  }
  let message: string;
  if (m.message === undefined || m.message === null) {
    message = `${VIA_DEFAULT_NAMES[via]} filesystem change`;
  } else if (typeof m.message === "string") {
    const encoder = new TextEncoder();
    if (encoder.encode(m.message).length > 4096) {
      throw new StoreHttpError(400, "invalid_input", "Commit message exceeds 4096 bytes");
    }
    for (let i = 0; i < m.message.length; i++) {
      const code = m.message.charCodeAt(i);
      if ((code < 0x20 || code === 0x7f) && code !== 0x0a && code !== 0x09) {
        throw new StoreHttpError(400, "invalid_input", "Commit message has control char");
      }
    }
    message = m.message;
  } else {
    throw new StoreHttpError(400, "invalid_input", "meta.message must be a string");
  }

  let author: string | null = null;
  if (m.author !== undefined && m.author !== null) {
    if (typeof m.author !== "string" || m.author.length === 0) {
      throw new StoreHttpError(400, "invalid_input", "Commit author must be non-empty");
    }
    if (new TextEncoder().encode(m.author).length > 255) {
      throw new StoreHttpError(400, "invalid_input", "Commit author exceeds 255 bytes");
    }
    for (let i = 0; i < m.author.length; i++) {
      const code = m.author.charCodeAt(i);
      if (code < 0x20 || code === 0x7f) {
        throw new StoreHttpError(400, "invalid_input", "Commit author has control char");
      }
    }
    author = m.author;
  }

  const mergedFrom = optionalHexBytes(m.merged_from, 33, "meta.merged_from");
  const displaced = optionalHexBytes(m.displaced, 33, "meta.displaced");
  const attempt = optionalHexBytes(m.attempt, 16, "meta.attempt");
  const lww =
    typeof m.lww_b64 === "string" ? requireB64Bytes(m.lww_b64, "meta.lww_b64") : new Uint8Array(0);
  const logical = optionalInt(m.logical, "meta.logical") ?? 0;
  const newCanonical = optionalInt(m.new_canonical, "meta.new_canonical") ?? 0;
  const newStored = optionalInt(m.new_stored, "meta.new_stored") ?? 0;
  const newMetadata = optionalInt(m.new_metadata, "meta.new_metadata") ?? 0;
  if (logical < 0 || newCanonical < 0 || newStored < 0 || newMetadata < 0) {
    throw new StoreHttpError(400, "invalid_input", "Commit statistics cannot be negative");
  }
  const timeMs = optionalInt(m.time_ms, "meta.time_ms");

  return {
    via,
    message,
    author,
    mergedFrom,
    lww,
    logical,
    newCanonical,
    newStored,
    newMetadata,
    displaced,
    attempt,
    timeMs,
  };
}

export function insertBindingHintBlocks(
  sql: SqlStorage,
  blocks: readonly BindingHintBlockInput[],
): Array<{ grp: number; seq: number; body_b64: string }> {
  if (blocks.length === 0) {
    return [];
  }
  if (blocks.length > 1024) {
    throw new StoreHttpError(400, "malformed", "too many binding_hint_blocks in one transaction");
  }
  const parsed = blocks.map((b) => {
    const grp = requireInt(b.grp, "binding_hint_block.grp");
    if (grp < 0) {
      throw new StoreHttpError(400, "malformed", "binding_hint_block.grp must be >= 0");
    }
    const body = requireB64Bytes(b.body_b64, "binding_hint_block.body_b64");
    if (body.length < 9 || body.length > 4000) {
      throw new StoreHttpError(400, "malformed", "binding_hint_block.body length out of bounds");
    }
    return { grp, body, bodyB64: bytesToB64(body) };
  });

  const uniqueGroups = Array.from(new Set(parsed.map((b) => b.grp)));
  const maxSeqByGrp = new Map<number, number>();
  const seqRows = selectByKeysChunked<number, { grp: number; max_seq: number }>(
    sql,
    (placeholders) =>
      `SELECT grp, MAX(seq) AS max_seq FROM binding_hint_block WHERE grp IN (${placeholders}) GROUP BY grp`,
    uniqueGroups,
  );
  for (const r of seqRows) {
    maxSeqByGrp.set(r.grp, r.max_seq);
  }

  const assigned: Array<{ grp: number; seq: number; body: Uint8Array; body_b64: string }> = [];
  for (const b of parsed) {
    const nextSeq = (maxSeqByGrp.get(b.grp) ?? 0) + 1;
    maxSeqByGrp.set(b.grp, nextSeq);
    assigned.push({ grp: b.grp, seq: nextSeq, body: b.body, body_b64: b.bodyB64 });
  }

  insertRowsChunked(
    sql,
    "INSERT INTO binding_hint_block (grp, seq, body)",
    3,
    assigned,
    (row) => [row.grp, row.seq, toSqlBlob(row.body)],
  );

  return assigned.map((r) => ({ grp: r.grp, seq: r.seq, body_b64: r.body_b64 }));
}

export function commitRecordToJson(row: {
  commit_id: ArrayBuffer;
  layer_stack_id: ArrayBuffer;
  root_id: ArrayBuffer;
  parent_commit_id: ArrayBuffer | null;
  base_layer_id: ArrayBuffer;
  second_parent_id: ArrayBuffer | null;
  branch_id: ArrayBuffer | null;
  via: number;
  message: string | null;
  merged_from_id: ArrayBuffer | null;
  created_ms: number;
  logical: number;
  new_canonical: number;
  new_stored: number;
  new_metadata: number;
  lww: ArrayBuffer;
  displaced_id: ArrayBuffer | null;
  attempt: ArrayBuffer | null;
  history_serial: number;
  author: string | null;
}): Record<string, unknown> {
  const parent = toOptBytes(row.parent_commit_id);
  const second = toOptBytes(row.second_parent_id);
  const branch = toOptBytes(row.branch_id);
  const mergedFrom = toOptBytes(row.merged_from_id);
  const displaced = toOptBytes(row.displaced_id);
  const attempt = toOptBytes(row.attempt);
  return {
    commit_id: bytesToHex(toBytes(row.commit_id)),
    layer_stack_id: bytesToHex(toBytes(row.layer_stack_id)),
    root_id: bytesToHex(toBytes(row.root_id)),
    parent_commit_id: parent ? bytesToHex(parent) : null,
    base_layer_id: bytesToHex(toBytes(row.base_layer_id)),
    second_parent_id: second ? bytesToHex(second) : null,
    branch_id: branch ? bytesToHex(branch) : null,
    via: row.via,
    message: row.message,
    merged_from_id: mergedFrom ? bytesToHex(mergedFrom) : null,
    created_ms: row.created_ms,
    logical: row.logical,
    new_canonical: row.new_canonical,
    new_stored: row.new_stored,
    new_metadata: row.new_metadata,
    lww_b64: bytesToB64(toBytes(row.lww)),
    displaced_id: displaced ? bytesToHex(displaced) : null,
    attempt: attempt ? bytesToHex(attempt) : null,
    history_serial: row.history_serial,
    author: row.author,
  };
}

export function getCommitByAttempt(
  sql: SqlStorage,
  attemptHex: string,
): {
  found: boolean;
  commit: Record<string, unknown> | null;
  head_seq: number;
  incarnation: number;
} {
  const { cfMeta, historyMeta } = requireInitialized(sql);
  const attempt = requireHexBytes(attemptHex, 16, "attempt");
  const rows = sql
    .exec<Parameters<typeof commitRecordToJson>[0]>(
      `SELECT commit_id, layer_stack_id, root_id, parent_commit_id, base_layer_id,
              second_parent_id, branch_id, via, message, merged_from_id, created_ms,
              logical, new_canonical, new_stored, new_metadata, lww, displaced_id,
              attempt, history_serial, author
       FROM "commit" WHERE attempt = ?`,
      attempt,
    )
    .toArray();
  return {
    found: rows.length > 0,
    commit: rows.length > 0 ? commitRecordToJson(rows[0]) : null,
    head_seq: cfMeta.head_seq,
    incarnation: historyMeta.catalog_incarnation,
  };
}
