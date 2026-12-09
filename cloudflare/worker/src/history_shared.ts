import { commitRecordToJson, parseAndCheckCommitMeta } from "./commit_meta";
import { deriveCommitId } from "./hash";
import { nextHistorySerial, recordCommitLineage } from "./lineage";
import { bytesToHex, requireString, StoreHttpError, toBytes, toOptBytes } from "./types";

const HISTORY_NAME_RE = /^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$/;

export function checkHistoryName(value: unknown, field: string): string {
  const s = requireString(value, field);
  if (s.length > 63 || !HISTORY_NAME_RE.test(s)) {
    throw new StoreHttpError(400, "invalid_input", `invalid history name in ${field}`);
  }
  return s;
}

export function resolveBranchSnapshot(sql: SqlStorage, branchId: Uint8Array): Record<string, unknown> {
  const rows = sql
    .exec<{
      branch_id: ArrayBuffer;
      layer_stack_id: ArrayBuffer;
      name: string;
      base_layer_id: ArrayBuffer;
      head_commit_id: ArrayBuffer | null;
      forked_from_id: ArrayBuffer | null;
      scope_id: ArrayBuffer;
      profile_id: ArrayBuffer;
      base_root_id: ArrayBuffer;
      head_root_id: ArrayBuffer | null;
      head_stack_id: ArrayBuffer | null;
      head_base_layer_id: ArrayBuffer | null;
    }>(
      `SELECT b.branch_id, b.layer_stack_id, b.name, b.base_layer_id, b.head_commit_id, b.forked_from_id,
              s.scope_id, s.profile_id, l.root_id AS base_root_id,
              c.root_id AS head_root_id, c.layer_stack_id AS head_stack_id, c.base_layer_id AS head_base_layer_id
       FROM branch b
       JOIN layer_stack s ON s.layer_stack_id = b.layer_stack_id
       JOIN layer l ON l.layer_id = b.base_layer_id
       LEFT JOIN "commit" c ON c.commit_id = b.head_commit_id
       WHERE b.branch_id = ?
         AND NOT EXISTS (SELECT 1 FROM branch_retired r WHERE r.branch_id = b.branch_id)
         AND NOT EXISTS (SELECT 1 FROM layer_stack_retired d WHERE d.layer_stack_id = b.layer_stack_id)`,
      branchId,
    )
    .toArray();
  if (rows.length === 0) {
    throw new StoreHttpError(404, "missing_branch", "branch snapshot missing");
  }
  const r = rows[0];
  const baseRoot = toBytes(r.base_root_id);
  const headCommit = toOptBytes(r.head_commit_id);
  const headRoot = toOptBytes(r.head_root_id);
  const forkedFrom = toOptBytes(r.forked_from_id);
  return {
    branch: {
      id: bytesToHex(toBytes(r.branch_id)),
      stack: bytesToHex(toBytes(r.layer_stack_id)),
      name: r.name,
      base_layer: bytesToHex(toBytes(r.base_layer_id)),
      head_commit: headCommit ? bytesToHex(headCommit) : null,
      forked_from: forkedFrom ? bytesToHex(forkedFrom) : null,
    },
    head_root: headRoot ? bytesToHex(headRoot) : null,
    base_root: bytesToHex(baseRoot),
    effective_root: bytesToHex(headRoot ?? baseRoot),
    scope: bytesToHex(toBytes(r.scope_id)),
    profile: bytesToHex(toBytes(r.profile_id)),
  };
}

export function checkStackNameTaken(sql: SqlStorage, name: string): void {
  const rows = sql
    .exec<{ name: string; deleted: number }>(
      `SELECT s.name, CASE WHEN r.layer_stack_id IS NULL THEN 0 ELSE 1 END AS deleted
       FROM layer_stack s
       LEFT JOIN layer_stack_retired r ON r.layer_stack_id = s.layer_stack_id
       WHERE s.name = ?`,
      name,
    )
    .toArray();
  if (rows.length > 0) {
    throw new StoreHttpError(409, "name_taken", "project name already taken", {
      holder_kind: "project",
      name: rows[0].name,
      state: rows[0].deleted !== 0 ? "deleted" : "live",
      source: "store",
    });
  }
}

export function checkBranchNameTaken(sql: SqlStorage, stack: Uint8Array, name: string): void {
  const rows = sql
    .exec<{ name: string; retired: number }>(
      `SELECT b.name, CASE WHEN r.branch_id IS NULL THEN 0 ELSE 1 END AS retired
       FROM branch b
       LEFT JOIN branch_retired r ON r.branch_id = b.branch_id
       WHERE b.layer_stack_id = ? AND b.name = ?`,
      stack,
      name,
    )
    .toArray();
  if (rows.length > 0) {
    throw new StoreHttpError(409, "name_taken", "branch name already taken", {
      holder_kind: "branch",
      name: rows[0].name,
      state: rows[0].retired !== 0 ? "retired" : "live",
      source: "store",
    });
  }
}

export function readProjectEpoch(sql: SqlStorage, stack: Uint8Array): number {
  const rows = sql
    .exec<{ epoch: number }>(
      "SELECT epoch FROM project_epoch WHERE layer_stack_id = ?",
      stack,
    )
    .toArray();
  if (rows.length !== 1) {
    throw new StoreHttpError(409, "conflict", "project epoch missing");
  }
  return rows[0].epoch;
}

export function confirmProjectEpoch(sql: SqlStorage, stack: Uint8Array, expectedEpoch: number): void {
  if (readProjectEpoch(sql, stack) !== expectedEpoch) {
    throw new StoreHttpError(409, "conflict", "project epoch moved");
  }
}

export function insertCommitChecked(
  sql: SqlStorage,
  params: {
    stack: Uint8Array;
    branch: Uint8Array;
    root: Uint8Array;
    parent: Uint8Array | null;
    baseLayer: Uint8Array;
    secondParent: Uint8Array | null;
    meta: ReturnType<typeof parseAndCheckCommitMeta>;
    nowMs: number;
    rejectDuplicateAttempt: boolean;
  },
): { commitRow: Record<string, unknown>; lineageRow: Record<string, unknown>; commitId: Uint8Array } {
  if (params.meta.attempt && params.rejectDuplicateAttempt) {
    const dup = sql
      .exec<{ commit_id: ArrayBuffer }>(
        'SELECT commit_id FROM "commit" WHERE attempt = ?',
        params.meta.attempt,
      )
      .toArray();
    if (dup.length > 0) {
      throw new StoreHttpError(409, "race", "duplicate commit attempt");
    }
  }

  const createdMs = params.meta.timeMs ?? params.nowMs;
  const commitId = deriveCommitId({
    root: params.root,
    parent: params.parent,
    baseLayer: params.baseLayer,
    secondParent: params.secondParent,
    branch: params.branch,
    viaCode: params.meta.via,
    message: params.meta.message,
    mergedFrom: params.meta.mergedFrom,
    displaced: params.meta.displaced,
    attempt: params.meta.attempt,
    caller: params.meta.caller,
  });

  const existing = sql
    .exec<{ commit_id: ArrayBuffer }>(
      'SELECT commit_id FROM "commit" WHERE commit_id = ?',
      commitId,
    )
    .toArray();
  if (existing.length > 0) {
    const row = sql
      .exec<Parameters<typeof commitRecordToJson>[0]>(
        `SELECT commit_id, layer_stack_id, root_id, parent_commit_id, base_layer_id,
                second_parent_id, branch_id, via, message, merged_from_id, created_ms,
                logical, new_canonical, new_stored, new_metadata, lww, displaced_id,
                attempt, history_serial, caller
         FROM "commit" WHERE commit_id = ?`,
        commitId,
      )
      .one();
    const lineage = sql
      .exec<{ run: ArrayBuffer; depth: number; newest: number; merged: ArrayBuffer | null }>(
        "SELECT run, depth, newest, merged FROM commit_lineage WHERE commit_id = ?",
        commitId,
      )
      .one();
    return {
      commitId,
      commitRow: commitRecordToJson(row),
      lineageRow: {
        commit_id: bytesToHex(commitId),
        run: bytesToHex(toBytes(lineage.run)),
        depth: lineage.depth,
        newest: lineage.newest,
        merged: lineage.merged ? bytesToHex(toBytes(lineage.merged)) : null,
      },
    };
  }

  const serial = nextHistorySerial(sql);
  sql.exec(
    `INSERT INTO "commit" (
      commit_id, layer_stack_id, root_id, parent_commit_id, base_layer_id,
      second_parent_id, branch_id, via, message, merged_from_id, created_ms,
      logical, new_canonical, new_stored, new_metadata, lww, displaced_id,
      history_serial, attempt, caller
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    commitId,
    params.stack,
    params.root,
    params.parent,
    params.baseLayer,
    params.secondParent,
    params.branch,
    params.meta.via,
    params.meta.message,
    params.meta.mergedFrom,
    createdMs,
    params.meta.logical,
    params.meta.newCanonical,
    params.meta.newStored,
    params.meta.newMetadata,
    params.meta.lww,
    params.meta.displaced,
    serial,
    params.meta.attempt,
    params.meta.caller,
  );
  recordCommitLineage(sql, commitId, params.parent, params.baseLayer, params.secondParent);

  const inserted = sql
    .exec<Parameters<typeof commitRecordToJson>[0]>(
      `SELECT commit_id, layer_stack_id, root_id, parent_commit_id, base_layer_id,
              second_parent_id, branch_id, via, message, merged_from_id, created_ms,
              logical, new_canonical, new_stored, new_metadata, lww, displaced_id,
              attempt, history_serial, caller
       FROM "commit" WHERE commit_id = ?`,
      commitId,
    )
    .one();
  const lineage = sql
    .exec<{ run: ArrayBuffer; depth: number; newest: number; merged: ArrayBuffer | null }>(
      "SELECT run, depth, newest, merged FROM commit_lineage WHERE commit_id = ?",
      commitId,
    )
    .one();

  return {
    commitId,
    commitRow: commitRecordToJson(inserted),
    lineageRow: {
      commit_id: bytesToHex(commitId),
      run: bytesToHex(toBytes(lineage.run)),
      depth: lineage.depth,
      newest: lineage.newest,
      merged: lineage.merged ? bytesToHex(toBytes(lineage.merged)) : null,
    },
  };
}
