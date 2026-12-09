import { appendChange } from "./changelog";
import { parseAndCheckCommitMeta } from "./commit_meta";
import { deriveLayerId } from "./hash";
import { HistoryOpOutcome } from "./history_gc_ops";
import {
  checkBranchNameTaken,
  checkHistoryName,
  confirmProjectEpoch,
  insertCommitChecked,
  readProjectEpoch,
  resolveBranchSnapshot,
} from "./history_shared";
import {
  absorbLayer,
  coveredHeight,
  getCommitLine,
  getLayerLine,
  isAncestor,
  nodeHistorySerial,
  recordLayerLineage,
} from "./lineage";
import {
  asRecord,
  bytesToHex,
  optionalHexBytes,
  requireHexBytes,
  requireInt,
  StoreHttpError,
  toBytes,
  toOptBytes,
} from "./types";

export function handleAddLayerOp(
  sql: SqlStorage,
  op: "add_layer" | "add_layer_with_root",
  body: Record<string, unknown>,
  nowMs: number,
): HistoryOpOutcome {
  const stack = requireHexBytes(body.stack, 17, "stack");
  const branchId = requireHexBytes(body.branch, 17, "branch");
  const commitId = requireHexBytes(body.commit, 33, "commit");
  const expectedStackHead = requireHexBytes(body.expected_stack_head, 33, "expected_stack_head");
  const expectedBranchBase = requireHexBytes(body.expected_branch_base, 33, "expected_branch_base");
  const preparedRoot =
    op === "add_layer_with_root" ? requireHexBytes(body.prepared_root, 32, "prepared_root") : null;

  const sRows = sql
    .exec<{ head_layer_id: ArrayBuffer }>(
      `SELECT head_layer_id FROM layer_stack
       WHERE layer_stack_id = ?
         AND NOT EXISTS (SELECT 1 FROM layer_stack_retired r WHERE r.layer_stack_id = layer_stack.layer_stack_id)`,
      stack,
    )
    .toArray();
  if (sRows.length === 0) {
    throw new StoreHttpError(404, "missing_layer_stack", "LayerStack not found");
  }
  const epoch = readProjectEpoch(sql, stack);
  const stackHead = toBytes(sRows[0].head_layer_id);

  const bRows = sql
    .exec<{ layer_stack_id: ArrayBuffer; base_layer_id: ArrayBuffer; head_commit_id: ArrayBuffer | null }>(
      `SELECT layer_stack_id, base_layer_id, head_commit_id FROM branch
       WHERE branch_id = ?
         AND NOT EXISTS (SELECT 1 FROM branch_retired r WHERE r.branch_id = branch.branch_id)
         AND NOT EXISTS (SELECT 1 FROM layer_stack_retired s WHERE s.layer_stack_id = branch.layer_stack_id)`,
      branchId,
    )
    .toArray();
  if (bRows.length === 0) {
    throw new StoreHttpError(404, "missing_branch", "Branch not found");
  }
  if (bytesToHex(toBytes(bRows[0].layer_stack_id)) !== bytesToHex(stack)) {
    throw new StoreHttpError(409, "integrity", "Branch ownership mismatch");
  }

  const cRows = sql
    .exec<{ layer_stack_id: ArrayBuffer; base_layer_id: ArrayBuffer; root_id: ArrayBuffer; logical: number }>(
      'SELECT layer_stack_id, base_layer_id, root_id, logical FROM "commit" WHERE commit_id = ?',
      commitId,
    )
    .toArray();
  if (cRows.length === 0) {
    throw new StoreHttpError(404, "missing_commit", "Commit not found");
  }
  if (bytesToHex(toBytes(cRows[0].layer_stack_id)) !== bytesToHex(stack)) {
    throw new StoreHttpError(409, "integrity", "Commit ownership mismatch");
  }

  const existingPub = sql
    .exec<{ layer_id: ArrayBuffer }>(
      "SELECT layer_id FROM layer WHERE source_branch_id = ? AND source_commit_id = ?",
      branchId,
      commitId,
    )
    .toArray();
  if (existingPub.length > 0) {
    return {
      result: {
        outcome: "up_to_date",
        layer: bytesToHex(toBytes(existingPub[0].layer_id)),
      },
      changeEntry: null,
    };
  }

  const actualBranchBase = toBytes(bRows[0].base_layer_id);
  const actualBranchHead = toOptBytes(bRows[0].head_commit_id);
  const held = actualBranchHead !== null && isAncestor(sql, commitId, actualBranchHead);
  if (!held || bytesToHex(actualBranchBase) !== bytesToHex(expectedBranchBase)) {
    throw new StoreHttpError(409, "head_moved", "Branch head moved", {
      expected_head: bytesToHex(commitId),
      actual_head: actualBranchHead ? bytesToHex(actualBranchHead) : null,
      expected_base: bytesToHex(expectedBranchBase),
      actual_base: bytesToHex(actualBranchBase),
    });
  }
  if (bytesToHex(toBytes(cRows[0].base_layer_id)) !== bytesToHex(actualBranchBase)) {
    throw new StoreHttpError(409, "base_mismatch", "Commit base mismatches Branch base", {
      commit_base: bytesToHex(toBytes(cRows[0].base_layer_id)),
      branch_base: bytesToHex(actualBranchBase),
    });
  }
  if (bytesToHex(stackHead) !== bytesToHex(expectedStackHead)) {
    throw new StoreHttpError(409, "stack_moved", "LayerStack head moved", {
      expected: bytesToHex(expectedStackHead),
      actual: bytesToHex(stackHead),
    });
  }

  const root = preparedRoot ?? toBytes(cRows[0].root_id);
  const headLayerRow = sql
    .exec<{ root_id: ArrayBuffer }>("SELECT root_id FROM layer WHERE layer_id = ?", stackHead)
    .one();
  if (bytesToHex(root) === bytesToHex(toBytes(headLayerRow.root_id))) {
    return {
      result: { outcome: "no_changes", head: bytesToHex(stackHead) },
      changeEntry: null,
    };
  }

  const headLine = getLayerLine(sql, stackHead);
  const sourceLine = getCommitLine(sql, commitId);
  const covered = coveredHeight(sql, stack, headLine.height, sourceLine);
  const overwroteCount = headLine.height - covered;
  const newLayerId = deriveLayerId(stack, stackHead, root);
  const serial = nodeHistorySerial(sql, commitId) ?? 0;

  const existingLayer = sql
    .exec<{ layer_id: ArrayBuffer }>("SELECT layer_id FROM layer WHERE layer_id = ?", newLayerId)
    .toArray();
  if (existingLayer.length === 0) {
    sql.exec(
      `INSERT INTO layer (
        layer_id, layer_stack_id, parent_layer_id, root_id,
        source_branch_id, source_commit_id, logical, overwrote, history_serial
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      newLayerId,
      stack,
      stackHead,
      root,
      branchId,
      commitId,
      cRows[0].logical,
      new Uint8Array(0),
      serial,
    );
    recordLayerLineage(sql, newLayerId, stack, headLine.height + 1, overwroteCount);
    absorbLayer(sql, stack, sourceLine, headLine.height + 1);
  }

  const adv = sql
    .exec<{ layer_stack_id: ArrayBuffer }>(
      "UPDATE layer_stack SET head_layer_id = ? WHERE layer_stack_id = ? AND head_layer_id = ? RETURNING layer_stack_id",
      newLayerId,
      stack,
      expectedStackHead,
    )
    .toArray();
  if (adv.length !== 1) {
    throw new StoreHttpError(409, "stack_moved", "LayerStack head moved concurrently");
  }
  confirmProjectEpoch(sql, stack, epoch);

  const layerRecord = {
    overwrote_count: overwroteCount,
    id: bytesToHex(newLayerId),
    stack: bytesToHex(stack),
    parent: bytesToHex(stackHead),
    root: bytesToHex(root),
    source_branch: bytesToHex(branchId),
    source_commit: bytesToHex(commitId),
    logical: cRows[0].logical,
    history_serial: serial,
  };
  const change = appendChange(
    sql,
    "add_layer",
    {
      layer: layerRecord,
      lineage: {
        layer_id: bytesToHex(newLayerId),
        layer_stack_id: bytesToHex(stack),
        height: headLine.height + 1,
        overwrote_count: overwroteCount,
      },
      stack_advance: {
        layer_stack_id: bytesToHex(stack),
        head_layer_id: bytesToHex(newLayerId),
      },
    },
    nowMs,
  );
  return {
    result: { outcome: "added", layer: layerRecord },
    changeEntry: change,
  };
}

export function handleMergeOp(
  sql: SqlStorage,
  op: "merge_branch" | "merge_into_branch",
  body: Record<string, unknown>,
  nowMs: number,
): HistoryOpOutcome {
  const intoExisting = op === "merge_into_branch";
  const stack = requireHexBytes(body.stack, 17, "stack");
  const branchId = requireHexBytes(body.branch, 17, "branch");
  const name = checkHistoryName(body.name, "name");
  const sidesRaw = Array.isArray(body.sides) ? body.sides : null;
  if (!sidesRaw || sidesRaw.length !== 2) {
    throw new StoreHttpError(400, "invalid_input", "merge requires 2 sides");
  }
  const sides = sidesRaw.map((item) => {
    const s = asRecord(item, "merge side");
    const kind = s.kind === "main" ? "main" : s.kind === "branch" ? "branch" : null;
    if (!kind) {
      throw new StoreHttpError(400, "invalid_input", "merge side kind must be main or branch");
    }
    const sideBranch = kind === "branch" ? requireHexBytes(s.branch, 17, "side.branch") : null;
    const expectedNode = requireHexBytes(s.node, 33, "side.node");
    return { kind, branch: sideBranch, expectedNode };
  });

  if (
    intoExisting &&
    (sides[0].kind !== "branch" || bytesToHex(sides[0].branch!) !== bytesToHex(branchId))
  ) {
    throw new StoreHttpError(400, "invalid_input", "merge_into_branch left side must match target branch");
  }

  const stackRows = sql
    .exec<{ head_layer_id: ArrayBuffer }>(
      `SELECT head_layer_id FROM layer_stack
       WHERE layer_stack_id = ?
         AND NOT EXISTS (SELECT 1 FROM layer_stack_retired r WHERE r.layer_stack_id = layer_stack.layer_stack_id)`,
      stack,
    )
    .toArray();
  if (stackRows.length === 0) {
    throw new StoreHttpError(404, "missing_layer_stack", "LayerStack not found");
  }
  const epoch = readProjectEpoch(sql, stack);

  for (const side of sides) {
    if (side.kind === "main") {
      const actual = toBytes(stackRows[0].head_layer_id);
      if (bytesToHex(actual) !== bytesToHex(side.expectedNode)) {
        throw new StoreHttpError(409, "stack_moved", "main moved before merge", {
          expected: bytesToHex(side.expectedNode),
          actual: bytesToHex(actual),
        });
      }
    } else {
      const bRows = sql
        .exec<{ layer_stack_id: ArrayBuffer; base_layer_id: ArrayBuffer; head_commit_id: ArrayBuffer | null }>(
          `SELECT layer_stack_id, base_layer_id, head_commit_id FROM branch
           WHERE branch_id = ?
             AND NOT EXISTS (SELECT 1 FROM branch_retired r WHERE r.branch_id = branch.branch_id)
             AND NOT EXISTS (SELECT 1 FROM layer_stack_retired s WHERE s.layer_stack_id = branch.layer_stack_id)`,
          side.branch,
        )
        .toArray();
      if (bRows.length === 0) {
        throw new StoreHttpError(404, "missing_branch", "merge side branch not found");
      }
      if (bytesToHex(toBytes(bRows[0].layer_stack_id)) !== bytesToHex(stack)) {
        throw new StoreHttpError(409, "integrity", "Branch ownership mismatch");
      }
      const actualBase = toBytes(bRows[0].base_layer_id);
      const actualHead = toOptBytes(bRows[0].head_commit_id);
      const actualNode = actualHead ?? actualBase;
      if (bytesToHex(actualNode) !== bytesToHex(side.expectedNode)) {
        throw new StoreHttpError(409, "head_moved", "merge side branch moved", {
          expected_head: side.expectedNode[0] === 0x12 ? bytesToHex(side.expectedNode) : null,
          actual_head: actualHead ? bytesToHex(actualHead) : null,
          expected_base: side.expectedNode[0] === 0x32 ? bytesToHex(side.expectedNode) : bytesToHex(actualBase),
          actual_base: bytesToHex(actualBase),
        });
      }
    }
  }

  if (!intoExisting) {
    const dup = sql
      .exec<{ branch_id: ArrayBuffer }>("SELECT branch_id FROM branch WHERE branch_id = ?", branchId)
      .toArray();
    if (dup.length > 0) {
      checkBranchNameTaken(sql, stack, name);
      throw new StoreHttpError(409, "integrity", "Branch identity already exists");
    }
    checkBranchNameTaken(sql, stack, name);
  }

  const headSpec = asRecord(body.head, "head");
  let baseLayer: Uint8Array;
  let headCommit: Uint8Array | null = null;
  let newCommitInfo: {
    commitRow: Record<string, unknown>;
    lineageRow: Record<string, unknown>;
  } | null = null;

  if (headSpec.kind === "node") {
    const node = requireHexBytes(headSpec.node, 33, "head.node");
    if (intoExisting && !isAncestor(sql, sides[0].expectedNode, node)) {
      throw new StoreHttpError(400, "invalid_input", "fast-forward target is not a descendant");
    }
    if (node[0] === 0x32) {
      baseLayer = node;
      headCommit = null;
    } else if (node[0] === 0x12) {
      const cRows = sql
        .exec<{ base_layer_id: ArrayBuffer; layer_stack_id: ArrayBuffer }>(
          'SELECT base_layer_id, layer_stack_id FROM "commit" WHERE commit_id = ?',
          node,
        )
        .toArray();
      if (cRows.length === 0) {
        throw new StoreHttpError(404, "missing_commit", "merge head commit not found");
      }
      if (bytesToHex(toBytes(cRows[0].layer_stack_id)) !== bytesToHex(stack)) {
        throw new StoreHttpError(409, "integrity", "merge node ownership");
      }
      baseLayer = toBytes(cRows[0].base_layer_id);
      headCommit = node;
    } else {
      throw new StoreHttpError(400, "invalid_input", "invalid merge head node tag");
    }
  } else if (headSpec.kind === "commit") {
    baseLayer = requireHexBytes(headSpec.base, 33, "head.base");
    const parent = optionalHexBytes(headSpec.parent, 33, "head.parent");
    const secondParent = requireHexBytes(headSpec.second_parent, 33, "head.second_parent");
    const root = requireHexBytes(headSpec.root, 32, "head.root");
    const meta = parseAndCheckCommitMeta(headSpec.meta);
    if (headSpec.time_ms !== undefined && headSpec.time_ms !== null) {
      meta.timeMs = requireInt(headSpec.time_ms, "head.time_ms");
    }
    const inserted = insertCommitChecked(sql, {
      stack,
      branch: branchId,
      root,
      parent,
      baseLayer,
      secondParent,
      meta,
      nowMs,
      rejectDuplicateAttempt: true,
    });
    headCommit = inserted.commitId;
    newCommitInfo = { commitRow: inserted.commitRow, lineageRow: inserted.lineageRow };
  } else {
    throw new StoreHttpError(400, "invalid_input", "head.kind must be node or commit");
  }

  if (intoExisting) {
    const moved = sql
      .exec<{ branch_id: ArrayBuffer }>(
        "UPDATE branch SET base_layer_id = ?, head_commit_id = ? WHERE branch_id = ? RETURNING branch_id",
        baseLayer,
        headCommit,
        branchId,
      )
      .toArray();
    if (moved.length !== 1) {
      throw new StoreHttpError(409, "integrity", "Branch move failed");
    }
  } else {
    sql.exec(
      "INSERT INTO branch (branch_id, layer_stack_id, name, base_layer_id, head_commit_id, forked_from_id) VALUES (?, ?, ?, ?, ?, ?)",
      branchId,
      stack,
      name,
      baseLayer,
      headCommit,
      sides[0].expectedNode,
    );
  }

  confirmProjectEpoch(sql, stack, epoch);
  const snapshot = resolveBranchSnapshot(sql, branchId);
  const change = appendChange(
    sql,
    op,
    {
      snapshot,
      commit: newCommitInfo?.commitRow ?? null,
      commit_lineage: newCommitInfo?.lineageRow ?? null,
    },
    nowMs,
  );
  return { result: { snapshot }, changeEntry: change };
}
