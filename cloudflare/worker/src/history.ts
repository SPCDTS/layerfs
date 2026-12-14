import { appendChange } from "./changelog";
import { insertBindingHintBlocks, parseAndCheckCommitMeta } from "./commit_meta";
import { deriveLayerId } from "./hash";
import { handleGcAndRemovalOp, HistoryOpOutcome } from "./history_gc_ops";
import { handleAddLayerOp, handleMergeOp } from "./history_merge_layer";
import {
  checkBranchNameTaken,
  checkHistoryName,
  checkStackNameTaken,
  confirmProjectEpoch,
  insertCommitChecked,
  readProjectEpoch,
  resolveBranchSnapshot,
} from "./history_shared";
import { enforcePublishLane } from "./lane";
import {
  firstParentAncestryContains,
  nextHistorySerial,
  recordLayerLineage,
} from "./lineage";
import {
  getCfStoreMeta,
  insertRowsChunked,
  requireInitialized,
} from "./schema";
import {
  asRecord,
  BindingHintBlockInput,
  bytesEqual,
  bytesToHex,
  ChangeEntry,
  optionalHexBytes,
  optionalInt,
  requireHexBytes,
  requireInt,
  requireString,
  StoreHttpError,
  toBytes,
  toOptBytes,
  toSqlBlob,
} from "./types";

function runHistoryOpInner(
  sql: SqlStorage,
  op: string,
  body: Record<string, unknown>,
  nowMs: number,
): HistoryOpOutcome {
  const { historyMeta, policy } = requireInitialized(sql);

  const gcOrRemoval = handleGcAndRemovalOp(sql, op, body, policy.trace_salt, nowMs);
  if (gcOrRemoval !== null) {
    return gcOrRemoval;
  }

  switch (op) {
    case "initialize_layerstack": {
      const stack = requireHexBytes(body.stack, 17, "stack");
      if (stack[0] !== 0x31) {
        throw new StoreHttpError(400, "invalid_input", "stack tag must be 0x31");
      }
      const name = checkHistoryName(body.name, "name");
      const scope = requireHexBytes(body.scope, 32, "scope");
      const profile = requireHexBytes(body.profile, 32, "profile");
      const genesisRoot = requireHexBytes(body.genesis_root, 32, "genesis_root");
      const logical = requireInt(body.logical, "logical");
      if (logical < 0) {
        throw new StoreHttpError(400, "invalid_input", "logical must be >= 0");
      }

      const existingStack = sql
        .exec<{ layer_stack_id: ArrayBuffer }>(
          "SELECT layer_stack_id FROM layer_stack WHERE layer_stack_id = ?",
          stack,
        )
        .toArray();
      if (existingStack.length > 0) {
        throw new StoreHttpError(409, "integrity", "LayerStack identity already exists");
      }
      checkStackNameTaken(sql, name);

      const genesis = deriveLayerId(stack, null, genesisRoot);
      const serial = nextHistorySerial(sql);
      sql.exec(
        "INSERT INTO layer_stack (layer_stack_id, name, scope_id, profile_id, head_layer_id) VALUES (?, ?, ?, ?, ?)",
        stack,
        name,
        scope,
        profile,
        genesis,
      );
      sql.exec("INSERT INTO project_epoch (layer_stack_id, epoch) VALUES (?, 0)", stack);
      sql.exec(
        "INSERT INTO layer (layer_id, layer_stack_id, parent_layer_id, root_id, source_branch_id, source_commit_id, logical, overwrote, history_serial) VALUES (?, ?, NULL, ?, NULL, NULL, ?, ?, ?)",
        genesis,
        stack,
        genesisRoot,
        logical,
        new Uint8Array(0),
        serial,
      );
      recordLayerLineage(sql, genesis, stack, 0, 0);

      const record = {
        id: bytesToHex(stack),
        name,
        scope: bytesToHex(scope),
        profile: bytesToHex(profile),
        head_layer: bytesToHex(genesis),
      };
      const change = appendChange(
        sql,
        "initialize_layerstack",
        {
          layer_stack: record,
          genesis_layer: {
            layer_id: bytesToHex(genesis),
            layer_stack_id: bytesToHex(stack),
            root_id: bytesToHex(genesisRoot),
            logical,
            history_serial: serial,
          },
        },
        nowMs,
      );
      return { result: { stack: record }, changeEntry: change };
    }

    case "fork": {
      const stack = requireHexBytes(body.stack, 17, "stack");
      const branchId = requireHexBytes(body.branch, 17, "branch");
      if (branchId[0] !== 0x11) {
        throw new StoreHttpError(400, "invalid_input", "branch tag must be 0x11");
      }
      const name = checkHistoryName(body.name, "name");
      const source = asRecord(body.source, "source");
      const ensure = body.ensure === true;

      const liveStack = sql
        .exec<{ layer_stack_id: ArrayBuffer }>(
          `SELECT layer_stack_id FROM layer_stack WHERE layer_stack_id = ?
           AND NOT EXISTS (SELECT 1 FROM layer_stack_retired r WHERE r.layer_stack_id = layer_stack.layer_stack_id)`,
          stack,
        )
        .toArray();
      if (liveStack.length === 0) {
        throw new StoreHttpError(404, "missing_layer_stack", "LayerStack not found");
      }
      const epoch = readProjectEpoch(sql, stack);

      let existingLive = false;
      if (ensure) {
        const namedRows = sql
          .exec<{ branch_id: ArrayBuffer; retired: number }>(
            `SELECT b.branch_id, CASE WHEN r.branch_id IS NULL THEN 0 ELSE 1 END AS retired
             FROM branch b
             LEFT JOIN branch_retired r ON r.branch_id = b.branch_id
             WHERE b.layer_stack_id = ? AND b.name = ?`,
            stack,
            name,
          )
          .toArray();
        if (namedRows.length > 0) {
          if (namedRows[0].retired !== 0) {
            throw new StoreHttpError(409, "name_taken", "branch name already taken", {
              holder_kind: "branch",
              name,
              state: "retired",
              source: "store",
            });
          }
          if (!bytesEqual(toBytes(namedRows[0].branch_id), branchId)) {
            throw new StoreHttpError(409, "integrity", "Branch identity mismatch");
          }
          existingLive = true;
        }
      }

      if (!existingLive) {
        const dupBranch = sql
          .exec<{ branch_id: ArrayBuffer }>(
            "SELECT branch_id FROM branch WHERE branch_id = ?",
            branchId,
          )
          .toArray();
        if (dupBranch.length > 0) {
          checkBranchNameTaken(sql, stack, name);
          throw new StoreHttpError(409, "integrity", "Branch identity already exists");
        }
        checkBranchNameTaken(sql, stack, name);
      }

      let baseLayer: Uint8Array;
      let headCommit: Uint8Array | null = null;
      let forkedFrom: Uint8Array;

      if (source.kind === "layer") {
        const layerId = requireHexBytes(source.layer, 33, "source.layer");
        const lRows = sql
          .exec<{ layer_stack_id: ArrayBuffer }>(
            "SELECT layer_stack_id FROM layer WHERE layer_id = ?",
            layerId,
          )
          .toArray();
        if (lRows.length === 0) {
          throw new StoreHttpError(404, "missing_layer", "source layer not found");
        }
        if (!bytesEqual(toBytes(lRows[0].layer_stack_id), stack)) {
          throw new StoreHttpError(409, "integrity", "Layer ownership mismatch");
        }
        baseLayer = layerId;
        forkedFrom = layerId;
      } else if (source.kind === "commit") {
        const srcBranch = requireHexBytes(source.branch, 17, "source.branch");
        const srcCommit = requireHexBytes(source.commit, 33, "source.commit");
        const bRows = sql
          .exec<{ layer_stack_id: ArrayBuffer; head_commit_id: ArrayBuffer | null }>(
            `SELECT layer_stack_id, head_commit_id FROM branch
             WHERE branch_id = ?
               AND NOT EXISTS (SELECT 1 FROM branch_retired r WHERE r.branch_id = branch.branch_id)
               AND NOT EXISTS (SELECT 1 FROM layer_stack_retired s WHERE s.layer_stack_id = branch.layer_stack_id)`,
            srcBranch,
          )
          .toArray();
        if (bRows.length === 0) {
          throw new StoreHttpError(404, "missing_branch", "source branch not found");
        }
        if (!bytesEqual(toBytes(bRows[0].layer_stack_id), stack)) {
          throw new StoreHttpError(409, "integrity", "Branch ownership mismatch");
        }
        const cRows = sql
          .exec<{ layer_stack_id: ArrayBuffer; base_layer_id: ArrayBuffer }>(
            'SELECT layer_stack_id, base_layer_id FROM "commit" WHERE commit_id = ?',
            srcCommit,
          )
          .toArray();
        if (cRows.length === 0) {
          throw new StoreHttpError(404, "missing_commit", "source commit not found");
        }
        if (!bytesEqual(toBytes(cRows[0].layer_stack_id), stack)) {
          throw new StoreHttpError(409, "integrity", "Commit ownership mismatch");
        }
        if (!firstParentAncestryContains(sql, toOptBytes(bRows[0].head_commit_id), srcCommit)) {
          throw new StoreHttpError(409, "not_in_history", "Commit not in source branch history");
        }
        baseLayer = toBytes(cRows[0].base_layer_id);
        headCommit = srcCommit;
        forkedFrom = srcCommit;
      } else {
        throw new StoreHttpError(400, "invalid_input", "source.kind must be layer or commit");
      }

      if (existingLive) {
        confirmProjectEpoch(sql, stack, epoch);
        const snapshot = resolveBranchSnapshot(sql, branchId);
        return { result: { existing: true, snapshot }, changeEntry: null };
      }

      sql.exec(
        "INSERT INTO branch (branch_id, layer_stack_id, name, base_layer_id, head_commit_id, forked_from_id) VALUES (?, ?, ?, ?, ?, ?)",
        branchId,
        stack,
        name,
        baseLayer,
        headCommit,
        forkedFrom,
      );
      confirmProjectEpoch(sql, stack, epoch);
      const snapshot = resolveBranchSnapshot(sql, branchId);
      const change = appendChange(sql, "fork", { snapshot }, nowMs);
      return { result: { existing: false, snapshot }, changeEntry: change };
    }

    case "commit_branch": {
      const branchId = requireHexBytes(body.branch, 17, "branch");
      const expectedHead = optionalHexBytes(body.expected_head, 33, "expected_head");
      const expectedBase = requireHexBytes(body.expected_base, 33, "expected_base");
      const expectedRoot = requireHexBytes(body.expected_root, 32, "expected_root");
      const candidateRoot = requireHexBytes(body.candidate_root, 32, "candidate_root");
      const profile = requireHexBytes(body.profile, 32, "profile");
      const scope = requireHexBytes(body.scope, 32, "scope");
      const secondParent = optionalHexBytes(body.second_parent, 33, "second_parent");
      const requiredHead = optionalHexBytes(body.required_head, 33, "required_head");
      const force = body.force === true;
      const meta = parseAndCheckCommitMeta(body.meta);

      if (meta.attempt) {
        const dup = sql
          .exec<{ commit_id: ArrayBuffer }>(
            'SELECT commit_id FROM "commit" WHERE attempt = ?',
            meta.attempt,
          )
          .toArray();
        if (dup.length > 0) {
          throw new StoreHttpError(409, "race", "duplicate commit attempt");
        }
      }

      const bRows = sql
        .exec<{
          layer_stack_id: ArrayBuffer;
          base_layer_id: ArrayBuffer;
          head_commit_id: ArrayBuffer | null;
          scope_id: ArrayBuffer;
          profile_id: ArrayBuffer;
          base_root_id: ArrayBuffer;
        }>(
          `SELECT b.layer_stack_id, b.base_layer_id, b.head_commit_id,
                  s.scope_id, s.profile_id, l.root_id AS base_root_id
           FROM branch b
           JOIN layer_stack s ON s.layer_stack_id = b.layer_stack_id
           JOIN layer l ON l.layer_id = b.base_layer_id
           WHERE b.branch_id = ?
             AND NOT EXISTS (SELECT 1 FROM branch_retired r WHERE r.branch_id = b.branch_id)
             AND NOT EXISTS (SELECT 1 FROM layer_stack_retired d WHERE d.layer_stack_id = b.layer_stack_id)`,
          branchId,
        )
        .toArray();
      if (bRows.length === 0) {
        throw new StoreHttpError(404, "missing_branch", "branch not found");
      }
      const b = bRows[0];
      const stack = toBytes(b.layer_stack_id);
      const epoch = readProjectEpoch(sql, stack);

      if (
        !bytesEqual(toBytes(b.profile_id), profile) ||
        !bytesEqual(toBytes(b.scope_id), scope)
      ) {
        throw new StoreHttpError(409, "integrity", "Commit context mismatch");
      }

      const actualBase = toBytes(b.base_layer_id);
      const actualHead = toOptBytes(b.head_commit_id);
      const baseRoot = toBytes(b.base_root_id);

      const baseMatches = bytesEqual(actualBase, expectedBase);
      const headMatches =
        (actualHead === null && expectedHead === null) ||
        (actualHead !== null &&
          expectedHead !== null &&
          bytesEqual(actualHead, expectedHead));
      const moved = !baseMatches || !headMatches;
      const answered = actualHead ?? actualBase;
      const refused =
        (moved && (!force || !baseMatches)) ||
        (requiredHead !== null && !bytesEqual(requiredHead, answered));
      if (refused) {
        throw new StoreHttpError(409, "head_moved", "Branch head moved", {
          expected_head: expectedHead ? bytesToHex(expectedHead) : null,
          actual_head: actualHead ? bytesToHex(actualHead) : null,
          expected_base: bytesToHex(expectedBase),
          actual_base: bytesToHex(actualBase),
        });
      }

      const rootOf = (head: Uint8Array | null): Uint8Array => {
        if (!head) {
          return baseRoot;
        }
        const rows = sql
          .exec<{ root_id: ArrayBuffer; layer_stack_id: ArrayBuffer; base_layer_id: ArrayBuffer }>(
            'SELECT root_id, layer_stack_id, base_layer_id FROM "commit" WHERE commit_id = ?',
            head,
          )
          .toArray();
        if (rows.length === 0) {
          throw new StoreHttpError(409, "integrity", "Branch Commit missing");
        }
        if (
          !bytesEqual(toBytes(rows[0].layer_stack_id), stack) ||
          !bytesEqual(toBytes(rows[0].base_layer_id), actualBase)
        ) {
          throw new StoreHttpError(409, "integrity", "Branch Commit ownership");
        }
        return toBytes(rows[0].root_id);
      };

      if (!bytesEqual(rootOf(expectedHead), expectedRoot)) {
        throw new StoreHttpError(409, "integrity", "Commit expected_root mismatch");
      }
      const currentRoot = rootOf(actualHead);
      if (bytesEqual(candidateRoot, currentRoot)) {
        return {
          result: {
            outcome: "up_to_date",
            head: actualHead ? bytesToHex(actualHead) : null,
            root: bytesToHex(currentRoot),
          },
          changeEntry: null,
        };
      }

      const displaced = moved && actualHead !== null ? actualHead : null;
      meta.displaced = displaced;
      const { commitId, commitRow, lineageRow } = insertCommitChecked(sql, {
        stack,
        branch: branchId,
        root: candidateRoot,
        parent: expectedHead,
        baseLayer: expectedBase,
        secondParent,
        meta,
        nowMs,
        rejectDuplicateAttempt: true,
      });

      const advanced =
        actualHead === null
          ? sql
              .exec<{ branch_id: ArrayBuffer }>(
                "UPDATE branch SET head_commit_id = ? WHERE branch_id = ? AND base_layer_id = ? AND head_commit_id IS NULL RETURNING branch_id",
                commitId,
                branchId,
                expectedBase,
              )
              .toArray()
          : sql
              .exec<{ branch_id: ArrayBuffer }>(
                "UPDATE branch SET head_commit_id = ? WHERE branch_id = ? AND base_layer_id = ? AND head_commit_id = ? RETURNING branch_id",
                commitId,
                branchId,
                expectedBase,
                actualHead,
              )
              .toArray();
      if (advanced.length !== 1) {
        throw new StoreHttpError(409, "head_moved", "Branch head moved concurrently");
      }
      confirmProjectEpoch(sql, stack, epoch);

      const change = appendChange(
        sql,
        "commit_branch",
        {
          commit: commitRow,
          commit_lineage: lineageRow,
          branch_advance: {
            branch_id: bytesToHex(branchId),
            head_commit_id: bytesToHex(commitId),
          },
        },
        nowMs,
      );
      return {
        result: {
          outcome: "committed",
          commit: commitRow,
          displaced: displaced ? bytesToHex(displaced) : null,
        },
        changeEntry: change,
      };
    }

    case "add_layer":
    case "add_layer_with_root":
      return handleAddLayerOp(sql, op, body, nowMs);

    case "merge_branch":
    case "merge_into_branch":
      return handleMergeOp(sql, op, body, nowMs);

    case "reserve_inodes": {
      const scope = requireHexBytes(body.scope, 32, "scope");
      const count = requireInt(body.count, "count");
      if (count <= 0) {
        throw new StoreHttpError(400, "invalid_input", "inode reservation count must be > 0");
      }
      const existing = sql
        .exec<{ highwater: number; authority_id: ArrayBuffer }>(
          "SELECT highwater, authority_id FROM scope_allocator WHERE scope_id = ?",
          scope,
        )
        .toArray();
      let highwater: number;
      if (existing.length === 0) {
        sql.exec(
          "INSERT INTO scope_allocator (scope_id, highwater, authority_id) VALUES (?, 0, ?)",
          scope,
          historyMeta.catalog_id,
        );
        highwater = 0;
      } else {
        if (!bytesEqual(toBytes(existing[0].authority_id), historyMeta.catalog_id)) {
          throw new StoreHttpError(409, "integrity", "scope authority mismatch");
        }
        highwater = existing[0].highwater;
      }
      const end = highwater + count;
      if (!Number.isSafeInteger(end) || end < highwater) {
        throw new StoreHttpError(409, "capacity", "inode serials capacity exceeded");
      }
      const adv = sql
        .exec<{ highwater: number }>(
          "UPDATE scope_allocator SET highwater = ? WHERE scope_id = ? AND highwater = ? RETURNING highwater",
          end,
          scope,
          highwater,
        )
        .toArray();
      if (adv.length !== 1) {
        throw new StoreHttpError(409, "integrity", "scope highwater race");
      }
      const reservation = {
        scope: bytesToHex(scope),
        start: highwater + 1,
        count,
      };
      const change = appendChange(
        sql,
        "reserve_inodes",
        {
          scope_id: bytesToHex(scope),
          highwater: end,
          authority_id: bytesToHex(historyMeta.catalog_id),
        },
        nowMs,
      );
      return { result: { reservation }, changeEntry: change };
    }

    case "record_bindings":
    case "record_overflow_bindings": {
      const blocks = Array.isArray(body.blocks)
        ? (body.blocks as BindingHintBlockInput[])
        : [];
      const inserted = insertBindingHintBlocks(sql, blocks);
      const change =
        inserted.length > 0
          ? appendChange(sql, "record_bindings", { blocks: inserted }, nowMs)
          : null;
      return { result: { count: inserted.length }, changeEntry: change };
    }

    case "record_file_digests": {
      const rawRows = Array.isArray(body.rows) ? body.rows : [];
      if (rawRows.length > 1024) {
        throw new StoreHttpError(400, "malformed", "file_digest batch exceeds 1024");
      }
      const floor = policy.small_file_threshold_bytes;
      const dedup = new Map<string, { digest: Uint8Array; length: number; root: Uint8Array }>();
      for (const item of rawRows) {
        const row = asRecord(item, "file_digest");
        const length = requireInt(row.length, "file_digest.length");
        if (length < 0) {
          throw new StoreHttpError(400, "invalid_input", "negative file_digest length");
        }
        if (length < floor) {
          continue;
        }
        const digest = requireHexBytes(row.digest, 32, "file_digest.digest");
        const root = requireHexBytes(row.root, 32, "file_digest.root");
        dedup.set(`${bytesToHex(digest)}:${length}`, { digest, length, root });
      }
      const items = Array.from(dedup.values());
      insertRowsChunked(
        sql,
        "INSERT INTO file_digest (digest, length, root)",
        3,
        items,
        (r) => [toSqlBlob(r.digest), r.length, toSqlBlob(r.root)],
        "ON CONFLICT(digest, length) DO UPDATE SET root = excluded.root",
      );
      const change =
        items.length > 0
          ? appendChange(
              sql,
              "record_file_digests",
              {
                rows: items.map((r) => ({
                  digest: bytesToHex(r.digest),
                  length: r.length,
                  root: bytesToHex(r.root),
                })),
              },
              nowMs,
            )
          : null;
      return { result: { count: items.length }, changeEntry: change };
    }

    default:
      throw new StoreHttpError(400, "invalid_input", `unsupported history op: ${op}`);
  }
}

export function executeHistoryOp(
  ctx: DurableObjectState,
  rawBody: unknown,
  nowMs: number,
): {
  op: string;
  result: Record<string, unknown>;
  head_seq: number;
  incarnation: number;
  change_entries: ChangeEntry[];
} {
  const body = asRecord(rawBody, "history/op");
  const op = requireString(body.op, "op");
  const sql = ctx.storage.sql;
  const { historyMeta } = requireInitialized(sql);

  const reqInc = optionalInt(body.catalog_incarnation, "catalog_incarnation");
  if (reqInc !== null && reqInc !== historyMeta.catalog_incarnation) {
    throw new StoreHttpError(409, "stale_store", "catalog incarnation mismatch");
  }

  const laneToken = typeof body.lane_token === "string" ? body.lane_token : null;
  const outcome = ctx.storage.transactionSync(() => {
    enforcePublishLane(sql, laneToken, nowMs);
    return runHistoryOpInner(sql, op, body, nowMs);
  });

  const cfMeta = getCfStoreMeta(sql)!;
  return {
    op,
    result: outcome.result,
    head_seq: cfMeta.head_seq,
    incarnation: historyMeta.catalog_incarnation,
    change_entries: outcome.changeEntry ? [outcome.changeEntry] : [],
  };
}
