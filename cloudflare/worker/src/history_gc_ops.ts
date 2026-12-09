import { appendChange } from "./changelog";
import {
  evaluateSharedLiveness,
  insertGcIntent,
  markGcIntentUncertain,
  parseGcIntent,
  queryScopeConflicts,
  readNodeMarkers,
  reconcileMachineIntents,
  releaseGcIntent,
  releaseGcIntentDone,
  SuppliedPlaceView,
  throwConflictError,
} from "./gc_intents";
import { deriveTraceKey } from "./hash";
import {
  highWater,
  removeUnreachableForStack,
  stackHighWater,
} from "./lineage";
import {
  asRecord,
  bytesToB64,
  bytesToHex,
  ChangeEntry,
  optionalHexBytes,
  requireB64Bytes,
  requireHexBytes,
  requireInt,
  requireString,
  StoreHttpError,
  toBytes,
  toOptBytes,
} from "./types";

const TEXT_ENCODER = new TextEncoder();

export interface HistoryOpOutcome {
  result: Record<string, unknown>;
  changeEntry: ChangeEntry | null;
}

function parsePathBytes(body: Record<string, unknown>, field = "path"): Uint8Array {
  if (typeof body.path_b64 === "string") {
    const b = requireB64Bytes(body.path_b64, "path_b64");
    if (b.length === 0 || b.length > 4096) {
      throw new StoreHttpError(400, "invalid_input", "removed path length out of bounds");
    }
    return b;
  }
  if (typeof body[field] === "string") {
    const b = TEXT_ENCODER.encode(body[field] as string);
    if (b.length === 0 || b.length > 4096) {
      throw new StoreHttpError(400, "invalid_input", "removed path length out of bounds");
    }
    return b;
  }
  throw new StoreHttpError(400, "invalid_input", "path or path_b64 is required");
}

function getLiveStack(
  sql: SqlStorage,
  stackId: Uint8Array,
): { name: string; headLayer: Uint8Array } | null {
  const rows = sql
    .exec<{ name: string; head_layer_id: ArrayBuffer }>(
      `SELECT name, head_layer_id FROM layer_stack
       WHERE layer_stack_id = ?
         AND NOT EXISTS (SELECT 1 FROM layer_stack_retired r WHERE r.layer_stack_id = layer_stack.layer_stack_id)`,
      stackId,
    )
    .toArray();
  if (rows.length === 0) {
    return null;
  }
  return { name: rows[0].name, headLayer: toBytes(rows[0].head_layer_id) };
}

function getLiveBranch(
  sql: SqlStorage,
  branchId: Uint8Array,
): { stack: Uint8Array; baseLayer: Uint8Array; headCommit: Uint8Array | null } | null {
  const rows = sql
    .exec<{
      layer_stack_id: ArrayBuffer;
      base_layer_id: ArrayBuffer;
      head_commit_id: ArrayBuffer | null;
    }>(
      `SELECT layer_stack_id, base_layer_id, head_commit_id FROM branch
       WHERE branch_id = ?
         AND NOT EXISTS (SELECT 1 FROM branch_retired r WHERE r.branch_id = branch.branch_id)
         AND NOT EXISTS (SELECT 1 FROM layer_stack_retired s WHERE s.layer_stack_id = branch.layer_stack_id)`,
      branchId,
    )
    .toArray();
  if (rows.length === 0) {
    return null;
  }
  return {
    stack: toBytes(rows[0].layer_stack_id),
    baseLayer: toBytes(rows[0].base_layer_id),
    headCommit: toOptBytes(rows[0].head_commit_id),
  };
}

function bumpProjectEpoch(sql: SqlStorage, stackId: Uint8Array): number {
  const updated = sql
    .exec<{ epoch: number }>(
      "UPDATE project_epoch SET epoch = epoch + 1 WHERE layer_stack_id = ? RETURNING epoch",
      stackId,
    )
    .toArray();
  if (updated.length !== 1) {
    throw new StoreHttpError(409, "conflict", "project epoch missing");
  }
  return updated[0].epoch;
}

function collectLiveHeads(sql: SqlStorage, stackId: Uint8Array): string[] {
  const stack = getLiveStack(sql, stackId);
  if (!stack) {
    throw new StoreHttpError(404, "missing_layer_stack", "project not found");
  }
  const heads = [bytesToHex(stack.headLayer)];
  const branches = sql
    .exec<{ base_layer_id: ArrayBuffer; head_commit_id: ArrayBuffer | null }>(
      `SELECT base_layer_id, head_commit_id FROM branch
       WHERE layer_stack_id = ?
         AND NOT EXISTS (SELECT 1 FROM branch_retired r WHERE r.branch_id = branch.branch_id)
         AND NOT EXISTS (SELECT 1 FROM layer_stack_retired s WHERE s.layer_stack_id = branch.layer_stack_id)`,
      stackId,
    )
    .toArray();
  for (const b of branches) {
    const head = toOptBytes(b.head_commit_id) ?? toBytes(b.base_layer_id);
    heads.push(bytesToHex(head));
  }
  return heads;
}

export function handleGcAndRemovalOp(
  sql: SqlStorage,
  op: string,
  body: Record<string, unknown>,
  traceSalt: Uint8Array,
  nowMs: number,
): HistoryOpOutcome | null {
  switch (op) {
    case "remove_layerstack": {
      const stack = requireHexBytes(body.stack, 17, "stack");
      if (!getLiveStack(sql, stack)) {
        throw new StoreHttpError(404, "missing_layer_stack", "layer stack not found");
      }
      sql.exec(
        `UPDATE store_totals SET logical = logical
          - (SELECT COALESCE(SUM(logical), 0) FROM layer WHERE layer_stack_id = ?)
          - (SELECT COALESCE(SUM(logical), 0) FROM "commit" WHERE layer_stack_id = ?)
         WHERE id = 1`,
        stack,
        stack,
      );
      sql.exec(
        'DELETE FROM absorbed WHERE run IN (SELECT l.run FROM commit_lineage l JOIN "commit" c ON c.commit_id = l.commit_id WHERE c.layer_stack_id = ?)',
        stack,
      );
      sql.exec(
        'DELETE FROM reach WHERE key = ? OR key IN (SELECT l.run FROM commit_lineage l JOIN "commit" c ON c.commit_id = l.commit_id WHERE c.layer_stack_id = ?)',
        stack,
        stack,
      );
      sql.exec(
        'DELETE FROM commit_lineage WHERE commit_id IN (SELECT commit_id FROM "commit" WHERE layer_stack_id = ?)',
        stack,
      );
      sql.exec("DELETE FROM layer_lineage WHERE layer_stack_id = ?", stack);
      sql.exec("DELETE FROM kept_node WHERE layer_stack_id = ?", stack);
      sql.exec("DELETE FROM branch WHERE layer_stack_id = ?", stack);
      sql.exec('DELETE FROM "commit" WHERE layer_stack_id = ?', stack);
      sql.exec("DELETE FROM layer WHERE layer_stack_id = ?", stack);
      sql.exec("DELETE FROM layer_stack WHERE layer_stack_id = ?", stack);
      const stackHex = bytesToHex(stack);
      const change = appendChange(sql, "remove_layerstack", { stack: stackHex }, nowMs);
      return { result: { removed: true }, changeEntry: change };
    }

    case "mark_branch_removed": {
      const branchId = requireHexBytes(body.branch, 17, "branch");
      const removedMs = requireInt(body.removed_ms, "removed_ms");
      const b = getLiveBranch(sql, branchId);
      if (!b) {
        throw new StoreHttpError(404, "missing_branch", "branch not found");
      }
      const epoch = bumpProjectEpoch(sql, b.stack);
      const ins = sql
        .exec<{ branch_id: ArrayBuffer }>(
          "INSERT INTO branch_retired (branch_id, removed_ms) VALUES (?, ?) ON CONFLICT(branch_id) DO NOTHING RETURNING branch_id",
          branchId,
          removedMs,
        )
        .toArray();
      if (ins.length === 0) {
        throw new StoreHttpError(409, "busy", "branch already removed");
      }
      const change = appendChange(
        sql,
        "mark_branch_removed",
        {
          branch_id: bytesToHex(branchId),
          layer_stack_id: bytesToHex(b.stack),
          removed_ms: removedMs,
          epoch,
        },
        nowMs,
      );
      return { result: { ok: true }, changeEntry: change };
    }

    case "mark_stack_deleted": {
      const stack = requireHexBytes(body.stack, 17, "stack");
      const deletedMs = requireInt(body.deleted_ms, "deleted_ms");
      if (!getLiveStack(sql, stack)) {
        throw new StoreHttpError(404, "missing_layer_stack", "layer stack not found");
      }
      const epoch = bumpProjectEpoch(sql, stack);
      const ins = sql
        .exec<{ layer_stack_id: ArrayBuffer }>(
          "INSERT INTO layer_stack_retired (layer_stack_id, deleted_ms) VALUES (?, ?) ON CONFLICT(layer_stack_id) DO NOTHING RETURNING layer_stack_id",
          stack,
          deletedMs,
        )
        .toArray();
      if (ins.length === 0) {
        throw new StoreHttpError(404, "missing_layer_stack", "layer stack already deleted");
      }
      const change = appendChange(
        sql,
        "mark_stack_deleted",
        {
          layer_stack_id: bytesToHex(stack),
          deleted_ms: deletedMs,
          epoch,
        },
        nowMs,
      );
      return { result: { ok: true }, changeEntry: change };
    }

    case "mark_path_removed": {
      const stack = requireHexBytes(body.stack, 17, "stack");
      const pathBytes = parsePathBytes(body);
      const frontierSerial = requireInt(body.frontier_serial, "frontier_serial");
      const removedMs = requireInt(body.removed_ms, "removed_ms");
      const key = deriveTraceKey(traceSalt, stack, pathBytes);
      sql.exec(
        `INSERT INTO path_removed (layer_stack_id, path_key, path, frontier_serial, removed_ms)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(layer_stack_id, path_key) DO UPDATE SET
           path = excluded.path,
           frontier_serial = excluded.frontier_serial,
           removed_ms = excluded.removed_ms`,
        stack,
        key,
        pathBytes,
        frontierSerial,
        removedMs,
      );
      const change = appendChange(
        sql,
        "mark_path_removed",
        {
          layer_stack_id: bytesToHex(stack),
          path_key: bytesToHex(key),
          path_b64: bytesToB64(pathBytes),
          frontier_serial: frontierSerial,
          removed_ms: removedMs,
        },
        nowMs,
      );
      return { result: { ok: true }, changeEntry: change };
    }

    case "remove_path": {
      const stack = requireHexBytes(body.stack, 17, "stack");
      const pathBytes = parsePathBytes(body);
      const removedMs = requireInt(body.removed_ms, "removed_ms");
      if (!getLiveStack(sql, stack)) {
        throw new StoreHttpError(404, "missing_layer_stack", "layer stack not found");
      }
      const key = deriveTraceKey(traceSalt, stack, pathBytes);
      const existing = sql
        .exec<{ path: ArrayBuffer; frontier_serial: number; removed_ms: number }>(
          "SELECT path, frontier_serial, removed_ms FROM path_removed WHERE layer_stack_id = ? AND path_key = ?",
          stack,
          key,
        )
        .toArray();
      const stackHigh = stackHighWater(sql, stack);
      if (existing.length > 0) {
        const storedPath = toBytes(existing[0].path);
        if (bytesToHex(storedPath) !== bytesToHex(pathBytes)) {
          throw new StoreHttpError(409, "integrity", "path marker key collision");
        }
        if (stackHigh <= existing[0].frontier_serial) {
          return {
            result: {
              kind: "up_to_date",
              stack: bytesToHex(stack),
              path_b64: bytesToB64(storedPath),
              frontier_serial: existing[0].frontier_serial,
              removed_ms: existing[0].removed_ms,
            },
            changeEntry: null,
          };
        }
      }
      const frontier = highWater(sql);
      sql.exec(
        `INSERT INTO path_removed (layer_stack_id, path_key, path, frontier_serial, removed_ms)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(layer_stack_id, path_key) DO UPDATE SET
           path = excluded.path,
           frontier_serial = excluded.frontier_serial,
           removed_ms = excluded.removed_ms`,
        stack,
        key,
        pathBytes,
        frontier,
        removedMs,
      );
      const epoch = bumpProjectEpoch(sql, stack);
      const change = appendChange(
        sql,
        "remove_path",
        {
          layer_stack_id: bytesToHex(stack),
          path_key: bytesToHex(key),
          path_b64: bytesToB64(pathBytes),
          frontier_serial: frontier,
          removed_ms: removedMs,
          epoch,
        },
        nowMs,
      );
      return {
        result: {
          kind: "removed",
          stack: bytesToHex(stack),
          path_b64: bytesToB64(pathBytes),
          frontier_serial: frontier,
          removed_ms: removedMs,
        },
        changeEntry: change,
      };
    }

    case "remove_unreachable": {
      const stack = requireHexBytes(body.stack, 17, "stack");
      const dryRun = body.dry_run === true;
      const count = removeUnreachableForStack(sql, stack, dryRun);
      const change =
        !dryRun && count > 0
          ? appendChange(
              sql,
              "remove_unreachable",
              { stack: bytesToHex(stack), count },
              nowMs,
            )
          : null;
      return { result: { count }, changeEntry: change };
    }

    case "gc_register": {
      const intent = parseGcIntent(body.intent);
      const supplied = body.place_view as SuppliedPlaceView | undefined;
      const row = insertGcIntent(sql, intent, nowMs, supplied);
      const change = appendChange(sql, "gc_register", row, nowMs);
      return { result: { ok: true }, changeEntry: change };
    }

    case "gc_register_mount": {
      const intent = parseGcIntent(body.intent);
      const supplied = body.place_view as SuppliedPlaceView | undefined;
      const row = insertGcIntent(sql, intent, nowMs, supplied);
      const stack = optionalHexBytes(body.stack, 17, "stack");
      const node = optionalHexBytes(body.node, 33, "node");
      let markers: { kind: "read"; serial: number; markers: unknown[] } | { kind: "not_read" } = {
        kind: "not_read",
      };
      if (stack && node) {
        const read = readNodeMarkers(sql, stack, node);
        if (read) {
          markers = { kind: "read", serial: read.serial, markers: read.markers };
        }
      }
      const change = appendChange(sql, "gc_register", row, nowMs);
      return { result: { markers }, changeEntry: change };
    }

    case "gc_release": {
      const opId = requireHexBytes(body.op_id, 16, "op_id");
      const released = releaseGcIntent(sql, opId);
      const change = released
        ? appendChange(sql, "gc_release", { op_id: bytesToHex(opId) }, nowMs)
        : null;
      return { result: { released }, changeEntry: change };
    }

    case "gc_mark_uncertain": {
      const opId = requireHexBytes(body.op_id, 16, "op_id");
      const updated = markGcIntentUncertain(sql, opId, nowMs);
      const change = updated
        ? appendChange(
            sql,
            "gc_mark_uncertain",
            { op_id: bytesToHex(opId), updated_ms: nowMs },
            nowMs,
          )
        : null;
      return { result: { marked: updated }, changeEntry: change };
    }

    case "gc_release_done": {
      const opId = requireHexBytes(body.op_id, 16, "op_id");
      const evidence = requireString(body.evidence, "evidence");
      const out = releaseGcIntentDone(sql, opId, evidence, nowMs);
      const change = out.retained
        ? appendChange(
            sql,
            "gc_release_done",
            {
              op_id: bytesToHex(opId),
              evidence,
              updated_ms: out.stamp,
              scope_kind: out.scopeKind,
              scope_id: out.scopeIdHex,
            },
            nowMs,
          )
        : null;
      return { result: { retained: out.retained }, changeEntry: change };
    }

    case "gc_liveness": {
      const rawIntents = Array.isArray(body.intents) ? body.intents : [];
      const supplied = body.place_view as SuppliedPlaceView | undefined;
      const verdicts = rawIntents.map((item) => {
        const parsed = parseGcIntent(item);
        return evaluateSharedLiveness(parsed, supplied);
      });
      return { result: { verdicts }, changeEntry: null };
    }

    case "gc_remove_branch": {
      const branchId = requireHexBytes(body.branch, 17, "branch");
      const removedMs = requireInt(body.removed_ms, "removed_ms");
      const intent = parseGcIntent(body.intent);
      const supplied = body.place_view as SuppliedPlaceView | undefined;
      const b = getLiveBranch(sql, branchId);
      if (!b) {
        throw new StoreHttpError(404, "missing_branch", "branch not found");
      }
      const conflicts = queryScopeConflicts(
        sql,
        "branch",
        branchId,
        b.stack,
        intent.project,
        intent.branch,
        "removal",
        intent.op_id,
      );
      if (conflicts.length > 0) {
        throwConflictError(conflicts, supplied);
      }
      const epoch = bumpProjectEpoch(sql, b.stack);
      const ins = sql
        .exec<{ branch_id: ArrayBuffer }>(
          "INSERT INTO branch_retired (branch_id, removed_ms) VALUES (?, ?) ON CONFLICT(branch_id) DO NOTHING RETURNING branch_id",
          branchId,
          removedMs,
        )
        .toArray();
      if (ins.length === 0) {
        throw new StoreHttpError(409, "busy", "branch already removed");
      }
      const change = appendChange(
        sql,
        "mark_branch_removed",
        {
          branch_id: bytesToHex(branchId),
          layer_stack_id: bytesToHex(b.stack),
          removed_ms: removedMs,
          epoch,
        },
        nowMs,
      );
      return { result: { ok: true }, changeEntry: change };
    }

    case "gc_delete_stack": {
      const stack = requireHexBytes(body.stack, 17, "stack");
      const deletedMs = requireInt(body.deleted_ms, "deleted_ms");
      const intent = parseGcIntent(body.intent);
      const supplied = body.place_view as SuppliedPlaceView | undefined;

      const existingRetired = sql
        .exec<{ deleted_ms: number }>(
          "SELECT deleted_ms FROM layer_stack_retired WHERE layer_stack_id = ?",
          stack,
        )
        .toArray();
      if (existingRetired.length > 0) {
        return {
          result: { kind: "retired", deleted_ms: existingRetired[0].deleted_ms },
          changeEntry: null,
        };
      }
      const live = getLiveStack(sql, stack);
      if (!live) {
        return { result: { kind: "absent" }, changeEntry: null };
      }
      const conflicts = queryScopeConflicts(
        sql,
        "project",
        stack,
        stack,
        live.name,
        null,
        "removal",
        intent.op_id,
      );
      if (conflicts.length > 0) {
        throwConflictError(conflicts, supplied);
      }
      const epoch = bumpProjectEpoch(sql, stack);
      sql.exec(
        "INSERT INTO layer_stack_retired (layer_stack_id, deleted_ms) VALUES (?, ?) ON CONFLICT(layer_stack_id) DO NOTHING",
        stack,
        deletedMs,
      );
      const change = appendChange(
        sql,
        "mark_stack_deleted",
        {
          layer_stack_id: bytesToHex(stack),
          deleted_ms: deletedMs,
          epoch,
        },
        nowMs,
      );
      return {
        result: { kind: "marked", deleted_ms: deletedMs },
        changeEntry: change,
      };
    }

    case "gc_remove_path": {
      const reqObj = asRecord(body.request, "request");
      const stack = requireHexBytes(reqObj.stack, 17, "request.stack");
      const pathBytes = parsePathBytes(reqObj);
      const removedMs = requireInt(reqObj.removed_ms, "request.removed_ms");
      const checkedList = Array.isArray(body.checked) ? body.checked : [];
      const checkedSet = new Set(
        checkedList.map((item) => bytesToHex(requireHexBytes(item, 33, "checked[]"))),
      );
      const intent = parseGcIntent(body.intent);
      const supplied = body.place_view as SuppliedPlaceView | undefined;

      const live = getLiveStack(sql, stack);
      if (!live) {
        throw new StoreHttpError(404, "missing_layer_stack", "layer stack not found");
      }
      const conflicts = queryScopeConflicts(
        sql,
        "project",
        stack,
        stack,
        intent.project ?? live.name,
        null,
        "removal",
        intent.op_id,
      );
      if (conflicts.length > 0) {
        throwConflictError(conflicts, supplied);
      }
      const key = deriveTraceKey(traceSalt, stack, pathBytes);
      const existing = sql
        .exec<{ path: ArrayBuffer; frontier_serial: number; removed_ms: number }>(
          "SELECT path, frontier_serial, removed_ms FROM path_removed WHERE layer_stack_id = ? AND path_key = ?",
          stack,
          key,
        )
        .toArray();
      const stackHigh = stackHighWater(sql, stack);
      if (existing.length > 0) {
        const storedPath = toBytes(existing[0].path);
        if (bytesToHex(storedPath) !== bytesToHex(pathBytes)) {
          throw new StoreHttpError(409, "integrity", "path marker key collision");
        }
        if (stackHigh <= existing[0].frontier_serial) {
          return {
            result: {
              kind: "up_to_date",
              stack: bytesToHex(stack),
              path_b64: bytesToB64(storedPath),
              frontier_serial: existing[0].frontier_serial,
              removed_ms: existing[0].removed_ms,
            },
            changeEntry: null,
          };
        }
      }
      const heads = collectLiveHeads(sql, stack);
      for (const h of heads) {
        if (!checkedSet.has(h)) {
          throw new StoreHttpError(409, "conflict", "project heads changed since check");
        }
      }
      const frontier = highWater(sql);
      sql.exec(
        `INSERT INTO path_removed (layer_stack_id, path_key, path, frontier_serial, removed_ms)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(layer_stack_id, path_key) DO UPDATE SET
           path = excluded.path,
           frontier_serial = excluded.frontier_serial,
           removed_ms = excluded.removed_ms`,
        stack,
        key,
        pathBytes,
        frontier,
        removedMs,
      );
      const epoch = bumpProjectEpoch(sql, stack);
      const change = appendChange(
        sql,
        "remove_path",
        {
          layer_stack_id: bytesToHex(stack),
          path_key: bytesToHex(key),
          path_b64: bytesToB64(pathBytes),
          frontier_serial: frontier,
          removed_ms: removedMs,
          epoch,
        },
        nowMs,
      );
      return {
        result: {
          kind: "removed",
          stack: bytesToHex(stack),
          path_b64: bytesToB64(pathBytes),
          frontier_serial: frontier,
          removed_ms: removedMs,
        },
        changeEntry: change,
      };
    }

    case "gc_reconcile_machine": {
      const machine = requireString(body.machine, "machine");
      const incarnation = requireString(body.incarnation, "incarnation");
      const reconcile = reconcileMachineIntents(sql, machine, incarnation);
      const change =
        reconcile.settled.length > 0
          ? appendChange(
              sql,
              "gc_reconcile_machine",
              { settled: reconcile.settled },
              nowMs,
            )
          : null;
      return { result: reconcile, changeEntry: change };
    }

    case "record_init": {
      const entries = requireInt(body.entries, "entries");
      if (entries <= 0) {
        throw new StoreHttpError(400, "invalid_input", "Init entries must be > 0");
      }
      const files = requireInt(body.files, "files");
      const bytes = requireInt(body.bytes, "bytes");
      const canonical = requireInt(body.canonical, "canonical");
      const stored = requireInt(body.stored, "stored");
      const metadata = requireInt(body.metadata, "metadata");
      const millis = requireInt(body.millis, "millis");
      const updated = sql
        .exec<{ id: number }>(
          `UPDATE store_totals
           SET init_entries = ?, init_files = ?, init_bytes = ?, init_canonical = ?,
               init_stored = ?, init_metadata = ?, init_millis = ?
           WHERE id = 1 AND init_entries = 0
           RETURNING id`,
          entries,
          files,
          bytes,
          canonical,
          stored,
          metadata,
          millis,
        )
        .toArray();
      if (updated.length !== 1) {
        throw new StoreHttpError(409, "integrity", "Init totals already recorded");
      }
      const change = appendChange(
        sql,
        "record_init",
        { entries, files, bytes, canonical, stored, metadata, millis },
        nowMs,
      );
      return { result: { ok: true }, changeEntry: change };
    }

    default:
      return null;
  }
}
