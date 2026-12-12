import { insertRowsChunked, selectByKeysChunked } from "./schema";
import { bytesEqual, bytesToHex, StoreHttpError, toBytes, toOptBytes, toSqlBlob } from "./types";

export interface CommitLine {
  stack: Uint8Array;
  run: Uint8Array;
  depth: number;
  newest: number;
  parent: Uint8Array | null;
}

export interface LayerLine {
  stack: Uint8Array;
  height: number;
  overwrote: number;
}

export interface Segment {
  run: Uint8Array;
  lo: number;
  hi: number;
}

export function nextHistorySerial(sql: SqlStorage): number {
  const row = sql
    .exec<{ serial: number }>(
      "UPDATE history_meta SET next_history_serial = next_history_serial + 1 WHERE id = 1 RETURNING next_history_serial - 1 AS serial",
    )
    .one();
  return row.serial;
}

export function highWater(sql: SqlStorage): number {
  const row = sql
    .exec<{ hw: number }>("SELECT next_history_serial - 1 AS hw FROM history_meta WHERE id = 1")
    .one();
  return row.hw;
}

export function stackHighWater(sql: SqlStorage, stack: Uint8Array): number {
  const row = sql
    .exec<{ hw: number }>(
      `SELECT COALESCE(MAX(history_serial), 0) AS hw FROM (
        SELECT history_serial FROM "commit" WHERE layer_stack_id = ?
        UNION ALL
        SELECT history_serial FROM layer WHERE layer_stack_id = ?
      )`,
      stack,
      stack,
    )
    .one();
  return row.hw;
}

export function nodeHistorySerial(sql: SqlStorage, node: Uint8Array): number | null {
  const rows = sql
    .exec<{ history_serial: number }>(
      `SELECT history_serial FROM "commit" WHERE commit_id = ?
       UNION ALL
       SELECT history_serial FROM layer WHERE layer_id = ?
       LIMIT 1`,
      node,
      node,
    )
    .toArray();
  return rows.length > 0 ? rows[0].history_serial : null;
}

export function getCommitLine(sql: SqlStorage, commitId: Uint8Array): CommitLine {
  const rows = sql
    .exec<{
      run: ArrayBuffer;
      depth: number;
      newest: number;
      layer_stack_id: ArrayBuffer;
      parent_commit_id: ArrayBuffer | null;
    }>(
      `SELECT l.run, l.depth, l.newest, c.layer_stack_id, c.parent_commit_id
       FROM commit_lineage l
       JOIN "commit" c ON c.commit_id = l.commit_id
       WHERE l.commit_id = ?`,
      commitId,
    )
    .toArray();
  if (rows.length === 0) {
    throw new StoreHttpError(404, "missing_commit", "commit not found");
  }
  const r = rows[0];
  return {
    run: toBytes(r.run),
    depth: r.depth,
    newest: r.newest,
    stack: toBytes(r.layer_stack_id),
    parent: toOptBytes(r.parent_commit_id),
  };
}

export function getLayerLine(sql: SqlStorage, layerId: Uint8Array): LayerLine {
  const rows = sql
    .exec<{
      layer_stack_id: ArrayBuffer;
      height: number;
      overwrote_count: number;
    }>(
      "SELECT layer_stack_id, height, overwrote_count FROM layer_lineage WHERE layer_id = ?",
      layerId,
    )
    .toArray();
  if (rows.length === 0) {
    throw new StoreHttpError(404, "missing_layer", "layer not found");
  }
  const r = rows[0];
  return {
    stack: toBytes(r.layer_stack_id),
    height: r.height,
    overwrote: r.overwrote_count,
  };
}

export interface RecordedCommitLineage {
  commit_id: string;
  run: string;
  depth: number;
  newest: number;
  merged: string | null;
}

export function recordCommitLineage(
  sql: SqlStorage,
  id: Uint8Array,
  parent: Uint8Array | null,
  baseLayer: Uint8Array,
  secondParent: Uint8Array | null,
): RecordedCommitLineage {
  let run: Uint8Array;
  let depth: number;
  let newest: number;

  if (parent) {
    const rows = sql
      .exec<{
        run: ArrayBuffer;
        depth: number;
        newest: number;
        continued: number;
      }>(
        `SELECT l.run, l.depth, l.newest,
                EXISTS (SELECT 1 FROM commit_lineage x WHERE x.run = l.run AND x.depth = l.depth + 1) AS continued
         FROM commit_lineage l
         WHERE l.commit_id = ?`,
        parent,
      )
      .toArray();
    if (rows.length === 0) {
      throw new StoreHttpError(404, "missing_commit", "parent commit lineage not found");
    }
    const r = rows[0];
    run = r.continued !== 0 ? id : toBytes(r.run);
    depth = r.depth + 1;
    newest = r.newest;
  } else {
    run = id;
    depth = 1;
    newest = getLayerLine(sql, baseLayer).height;
  }

  let merged: Uint8Array | null = null;
  if (secondParent) {
    if (secondParent[0] === 0x12) {
      const secondLine = getCommitLine(sql, secondParent);
      newest = Math.max(newest, secondLine.newest);
      merged = secondParent;
    } else if (secondParent[0] === 0x32) {
      const secondLayer = getLayerLine(sql, secondParent);
      newest = Math.max(newest, secondLayer.height);
    } else {
      throw new StoreHttpError(400, "invalid_input", "invalid second_parent node tag");
    }
  }

  sql.exec(
    "INSERT INTO commit_lineage (commit_id, run, depth, newest, merged) VALUES (?, ?, ?, ?, ?)",
    id,
    run,
    depth,
    newest,
    merged,
  );
  return {
    commit_id: bytesToHex(id),
    run: bytesToHex(run),
    depth,
    newest,
    merged: merged ? bytesToHex(merged) : null,
  };
}

export function recordLayerLineage(
  sql: SqlStorage,
  id: Uint8Array,
  stack: Uint8Array,
  height: number,
  overwrote: number,
): void {
  sql.exec(
    "INSERT INTO layer_lineage (layer_id, layer_stack_id, height, overwrote_count) VALUES (?, ?, ?, ?)",
    id,
    stack,
    height,
    overwrote,
  );
}

function absorbedBelow(sql: SqlStorage, run: Uint8Array, below: number | null): number {
  const rows =
    below === null
      ? sql
          .exec<{ depth: number }>(
            "SELECT depth FROM absorbed WHERE run = ? ORDER BY height DESC, depth DESC LIMIT 1",
            run,
          )
          .toArray()
      : sql
          .exec<{ depth: number }>(
            "SELECT depth FROM absorbed WHERE run = ? AND height < ? ORDER BY height DESC, depth DESC LIMIT 1",
            run,
            below,
          )
          .toArray();
  return rows.length > 0 ? rows[0].depth : 0;
}

function absorbedHeight(sql: SqlStorage, run: Uint8Array, depth: number): number | null {
  const rows = sql
    .exec<{ height: number }>(
      "SELECT height FROM absorbed WHERE run = ? AND depth >= ? ORDER BY depth LIMIT 1",
      run,
      depth,
    )
    .toArray();
  return rows.length > 0 ? rows[0].height : null;
}

function reachHeight(sql: SqlStorage, key: Uint8Array, x: number): number | null {
  const rows = sql
    .exec<{ height: number }>(
      "SELECT height FROM reach WHERE key = ? AND x <= ? ORDER BY x DESC LIMIT 1",
      key,
      x,
    )
    .toArray();
  return rows.length > 0 ? rows[0].height : null;
}

function reachInsert(sql: SqlStorage, key: Uint8Array, x: number, height: number): void {
  sql.exec("DELETE FROM reach WHERE key = ? AND x >= ?", key, x);
  sql.exec("INSERT INTO reach (key, x, height) VALUES (?, ?, ?)", key, x, height);
}

function explore(
  sql: SqlStorage,
  startRun: Uint8Array,
  startDepth: number,
  below: number | null,
  visit: (seg: Segment) => boolean,
): boolean {
  const explored = new Map<string, { lo: number; done: number }>();
  const pending: Array<{ run: Uint8Array; hi: number }> = [{ run: startRun, hi: startDepth }];

  while (pending.length > 0) {
    const item = pending.pop()!;
    const runHex = bytesToHex(item.run);
    const prev = explored.get(runHex);
    let lo: number;
    let from: number;
    let first: boolean;

    if (prev) {
      if (prev.done >= item.hi) {
        continue;
      }
      lo = prev.lo;
      from = Math.max(prev.done, lo);
      first = false;
    } else {
      lo = absorbedBelow(sql, item.run, below);
      from = lo;
      first = true;
    }

    if (item.hi <= lo) {
      explored.set(runHex, { lo, done: lo });
      continue;
    }
    explored.set(runHex, { lo, done: item.hi });

    if (visit({ run: item.run, lo, hi: item.hi })) {
      return true;
    }

    const merges = sql
      .exec<{ merged: ArrayBuffer }>(
        "SELECT merged FROM commit_lineage WHERE run = ? AND depth > ? AND depth <= ? AND merged IS NOT NULL",
        item.run,
        from,
        item.hi,
      )
      .toArray();

    for (const m of merges) {
      const line = getCommitLine(sql, toBytes(m.merged));
      pending.push({ run: line.run, hi: line.depth });
    }

    if (first && lo === 0) {
      const runStart = getCommitLine(sql, item.run);
      if (runStart.parent) {
        const pLine = getCommitLine(sql, runStart.parent);
        pending.push({ run: pLine.run, hi: pLine.depth });
      }
    }
  }
  return false;
}

export function firstParentAncestryContains(
  sql: SqlStorage,
  head: Uint8Array | null,
  target: Uint8Array,
): boolean {
  if (!head) {
    return false;
  }
  const targetLine = getCommitLine(sql, target);
  let current = getCommitLine(sql, head);
  while (true) {
    if (current.depth < targetLine.depth) {
      return false;
    }
    if (bytesEqual(current.run, targetLine.run)) {
      return true;
    }
    const runStart = getCommitLine(sql, current.run);
    if (!runStart.parent) {
      return false;
    }
    current = getCommitLine(sql, runStart.parent);
  }
}

export function isAncestor(
  sql: SqlStorage,
  ancestor: Uint8Array,
  descendant: Uint8Array,
): boolean {
  if (bytesEqual(ancestor, descendant)) {
    return true;
  }

  const readNode = (
    id: Uint8Array,
  ):
    | { kind: "layer"; stack: Uint8Array; newest: number }
    | { kind: "commit"; stack: Uint8Array; newest: number; line: CommitLine } => {
    if (id[0] === 0x32) {
      const l = getLayerLine(sql, id);
      return { kind: "layer", stack: l.stack, newest: l.height };
    }
    if (id[0] === 0x12) {
      const c = getCommitLine(sql, id);
      return { kind: "commit", stack: c.stack, newest: c.newest, line: c };
    }
    throw new StoreHttpError(400, "invalid_input", "invalid history node identity");
  };

  const a = readNode(ancestor);
  const d = readNode(descendant);
  if (!bytesEqual(a.stack, d.stack)) {
    return false;
  }
  if (a.kind === "layer") {
    return a.newest <= d.newest;
  }
  const absorbed = absorbedHeight(sql, a.line.run, a.line.depth);
  if (absorbed !== null && absorbed <= d.newest) {
    return true;
  }
  if (d.kind === "layer") {
    return false;
  }
  if (a.line.newest > d.line.newest) {
    return false;
  }
  return explore(sql, d.line.run, d.line.depth, absorbed, (seg) => {
    return bytesEqual(seg.run, a.line.run) && seg.lo < a.line.depth && a.line.depth <= seg.hi;
  });
}

export function coveredHeight(
  sql: SqlStorage,
  stack: Uint8Array,
  headHeight: number,
  source: CommitLine,
): number {
  let covered = source.newest;
  if (covered >= headHeight) {
    return headHeight;
  }
  const stackReach = reachHeight(sql, stack, covered);
  if (stackReach !== null) {
    covered = Math.max(covered, stackReach);
  }
  explore(sql, source.run, source.depth, source.newest + 1, (seg) => {
    const h = reachHeight(sql, seg.run, seg.hi);
    if (h !== null) {
      covered = Math.max(covered, h);
    }
    return covered >= headHeight;
  });
  return Math.min(covered, headHeight);
}

export function absorbLayer(
  sql: SqlStorage,
  stack: Uint8Array,
  source: CommitLine,
  height: number,
): void {
  const before = absorbedHeight(sql, source.run, source.depth);
  explore(sql, source.run, source.depth, null, (seg) => {
    sql.exec(
      "INSERT OR REPLACE INTO absorbed (run, depth, height) VALUES (?, ?, ?)",
      seg.run,
      seg.hi,
      height,
    );
    return false;
  });
  reachInsert(sql, source.run, source.depth, height);
  if (before !== null) {
    reachInsert(sql, stack, before, height);
  }
}

export function closeHistoryClosure(sql: SqlStorage): number {
  sql.exec("DELETE FROM kept_node");
  sql.exec(`
    INSERT OR IGNORE INTO kept_node (layer_stack_id, kind, node_id, serial)
    SELECT s.layer_stack_id, 'stack', s.layer_stack_id, 0 FROM layer_stack s
      WHERE NOT EXISTS (SELECT 1 FROM layer_stack_retired r WHERE r.layer_stack_id = s.layer_stack_id)
    UNION ALL
    SELECT l.layer_stack_id, 'layer', l.layer_id, l.history_serial FROM layer l
      WHERE NOT EXISTS (SELECT 1 FROM layer_stack_retired r WHERE r.layer_stack_id = l.layer_stack_id)
    UNION ALL
    SELECT b.layer_stack_id, 'branch', b.branch_id, 0 FROM branch b
      WHERE NOT EXISTS (SELECT 1 FROM branch_retired r WHERE r.branch_id = b.branch_id)
        AND NOT EXISTS (SELECT 1 FROM layer_stack_retired r WHERE r.layer_stack_id = b.layer_stack_id)
  `);

  let frontier = sql
    .exec<{ kind: string; node_id: ArrayBuffer }>(
      "SELECT kind, node_id FROM kept_node WHERE kind IN ('branch', 'layer')",
    )
    .toArray()
    .map((r) => ({ kind: r.kind, id: toBytes(r.node_id) }));

  while (frontier.length > 0) {
    const branchIds: Uint8Array[] = [];
    const layerIds: Uint8Array[] = [];
    const commitIds: Uint8Array[] = [];
    for (const item of frontier) {
      if (item.kind === "branch") {
        branchIds.push(item.id);
      } else if (item.kind === "layer") {
        layerIds.push(item.id);
      } else if (item.kind === "commit") {
        commitIds.push(item.id);
      }
    }

    const candidates = new Map<
      string,
      { stack: Uint8Array; kind: "commit" | "layer" | "branch"; nodeId: Uint8Array }
    >();
    const enqueueCandidate = (
      stack: Uint8Array,
      kind: "commit" | "layer" | "branch",
      nodeId: Uint8Array | null,
    ): void => {
      if (!nodeId) {
        return;
      }
      const key = `${kind}:${bytesToHex(nodeId)}`;
      if (!candidates.has(key)) {
        candidates.set(key, { stack, kind, nodeId });
      }
    };

    if (branchIds.length > 0) {
      const rows = selectByKeysChunked<
        ArrayBuffer,
        {
          layer_stack_id: ArrayBuffer;
          base_layer_id: ArrayBuffer;
          head_commit_id: ArrayBuffer | null;
          forked_from_id: ArrayBuffer | null;
        }
      >(
        sql,
        (placeholders) =>
          `SELECT layer_stack_id, base_layer_id, head_commit_id, forked_from_id FROM branch WHERE branch_id IN (${placeholders})`,
        branchIds.map(toSqlBlob),
      );
      for (const b of rows) {
        const stack = toBytes(b.layer_stack_id);
        enqueueCandidate(stack, "layer", toBytes(b.base_layer_id));
        const headCommit = toOptBytes(b.head_commit_id);
        if (headCommit) {
          enqueueCandidate(stack, "commit", headCommit);
        }
        const forkedFrom = toOptBytes(b.forked_from_id);
        if (forkedFrom) {
          if (forkedFrom[0] === 0x12) {
            enqueueCandidate(stack, "commit", forkedFrom);
          } else if (forkedFrom[0] === 0x32) {
            enqueueCandidate(stack, "layer", forkedFrom);
          }
        }
      }
    }

    if (layerIds.length > 0) {
      const rows = selectByKeysChunked<
        ArrayBuffer,
        {
          layer_stack_id: ArrayBuffer;
          parent_layer_id: ArrayBuffer | null;
          source_branch_id: ArrayBuffer | null;
          source_commit_id: ArrayBuffer | null;
        }
      >(
        sql,
        (placeholders) =>
          `SELECT layer_stack_id, parent_layer_id, source_branch_id, source_commit_id FROM layer WHERE layer_id IN (${placeholders})`,
        layerIds.map(toSqlBlob),
      );
      for (const l of rows) {
        const stack = toBytes(l.layer_stack_id);
        const parentLayer = toOptBytes(l.parent_layer_id);
        const sourceBranch = toOptBytes(l.source_branch_id);
        const sourceCommit = toOptBytes(l.source_commit_id);
        if (parentLayer) {
          enqueueCandidate(stack, "layer", parentLayer);
        }
        if (sourceCommit) {
          enqueueCandidate(stack, "commit", sourceCommit);
        }
        if (sourceBranch) {
          enqueueCandidate(stack, "branch", sourceBranch);
        }
      }
    }

    if (commitIds.length > 0) {
      const rows = selectByKeysChunked<
        ArrayBuffer,
        {
          layer_stack_id: ArrayBuffer;
          parent_commit_id: ArrayBuffer | null;
          base_layer_id: ArrayBuffer;
          second_parent_id: ArrayBuffer | null;
          branch_id: ArrayBuffer | null;
          merged_from_id: ArrayBuffer | null;
          displaced_id: ArrayBuffer | null;
        }
      >(
        sql,
        (placeholders) =>
          `SELECT layer_stack_id, parent_commit_id, base_layer_id, second_parent_id, branch_id, merged_from_id, displaced_id
           FROM "commit" WHERE commit_id IN (${placeholders})`,
        commitIds.map(toSqlBlob),
      );
      for (const c of rows) {
        const stack = toBytes(c.layer_stack_id);
        enqueueCandidate(stack, "layer", toBytes(c.base_layer_id));
        const parent = toOptBytes(c.parent_commit_id);
        if (parent) {
          enqueueCandidate(stack, "commit", parent);
        }
        const branch = toOptBytes(c.branch_id);
        if (branch) {
          enqueueCandidate(stack, "branch", branch);
        }
        for (const extra of [
          toOptBytes(c.second_parent_id),
          toOptBytes(c.merged_from_id),
          toOptBytes(c.displaced_id),
        ]) {
          if (extra) {
            if (extra[0] === 0x12) {
              enqueueCandidate(stack, "commit", extra);
            } else if (extra[0] === 0x32) {
              enqueueCandidate(stack, "layer", extra);
            }
          }
        }
      }
    }

    if (candidates.size === 0) {
      break;
    }

    const candCommitIds: Uint8Array[] = [];
    const candLayerIds: Uint8Array[] = [];
    const candBranchIds: Uint8Array[] = [];
    for (const c of candidates.values()) {
      if (c.kind === "commit") {
        candCommitIds.push(c.nodeId);
      } else if (c.kind === "layer") {
        candLayerIds.push(c.nodeId);
      } else {
        candBranchIds.push(c.nodeId);
      }
    }

    const alreadyKept = new Set<string>();
    const checkKeptKind = (kind: "commit" | "layer" | "branch", ids: readonly Uint8Array[]): void => {
      if (ids.length === 0) {
        return;
      }
      const existing = selectByKeysChunked<ArrayBuffer, { node_id: ArrayBuffer }>(
        sql,
        (placeholders) =>
          `SELECT node_id FROM kept_node WHERE node_id IN (${placeholders}) AND kind = ?`,
        ids.map(toSqlBlob),
        [kind],
      );
      for (const row of existing) {
        alreadyKept.add(`${kind}:${bytesToHex(toBytes(row.node_id))}`);
      }
    };
    checkKeptKind("commit", candCommitIds);
    checkKeptKind("layer", candLayerIds);
    checkKeptKind("branch", candBranchIds);

    const toInsert: Array<{
      stack: Uint8Array;
      kind: "commit" | "layer" | "branch";
      nodeId: Uint8Array;
      serial: number;
    }> = [];
    const newCommitIds: Uint8Array[] = [];
    const newLayerIds: Uint8Array[] = [];
    for (const [key, c] of candidates.entries()) {
      if (alreadyKept.has(key)) {
        continue;
      }
      if (c.kind === "commit") {
        newCommitIds.push(c.nodeId);
      } else if (c.kind === "layer") {
        newLayerIds.push(c.nodeId);
      }
      toInsert.push({ stack: c.stack, kind: c.kind, nodeId: c.nodeId, serial: 0 });
    }

    if (toInsert.length === 0) {
      break;
    }

    const serialMap = new Map<string, number>();
    if (newCommitIds.length > 0) {
      const sRows = selectByKeysChunked<
        ArrayBuffer,
        { commit_id: ArrayBuffer; history_serial: number }
      >(
        sql,
        (placeholders) =>
          `SELECT commit_id, history_serial FROM "commit" WHERE commit_id IN (${placeholders})`,
        newCommitIds.map(toSqlBlob),
      );
      for (const r of sRows) {
        serialMap.set(`commit:${bytesToHex(toBytes(r.commit_id))}`, r.history_serial);
      }
    }
    if (newLayerIds.length > 0) {
      const sRows = selectByKeysChunked<
        ArrayBuffer,
        { layer_id: ArrayBuffer; history_serial: number }
      >(
        sql,
        (placeholders) =>
          `SELECT layer_id, history_serial FROM layer WHERE layer_id IN (${placeholders})`,
        newLayerIds.map(toSqlBlob),
      );
      for (const r of sRows) {
        serialMap.set(`layer:${bytesToHex(toBytes(r.layer_id))}`, r.history_serial);
      }
    }

    insertRowsChunked(
      sql,
      "INSERT INTO kept_node (layer_stack_id, kind, node_id, serial)",
      4,
      toInsert,
      (row) => [
        toSqlBlob(row.stack),
        row.kind,
        toSqlBlob(row.nodeId),
        serialMap.get(`${row.kind}:${bytesToHex(row.nodeId)}`) ?? 0,
      ],
      "ON CONFLICT(layer_stack_id, kind, node_id) DO NOTHING",
    );

    frontier = toInsert.map((row) => ({ kind: row.kind, id: row.nodeId }));
  }

  return sql.exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM kept_node").one().cnt;
}

export function removeUnreachableForStack(
  sql: SqlStorage,
  stack: Uint8Array,
  dryRun: boolean,
): number {
  closeHistoryClosure(sql);
  const count = sql
    .exec<{ cnt: number }>(
      `SELECT
         (SELECT COUNT(*) FROM "commit" c WHERE c.layer_stack_id = ? AND NOT EXISTS (SELECT 1 FROM kept_node k WHERE k.kind = 'commit' AND k.node_id = c.commit_id))
       + (SELECT COUNT(*) FROM layer l WHERE l.layer_stack_id = ? AND NOT EXISTS (SELECT 1 FROM kept_node k WHERE k.kind = 'layer' AND k.node_id = l.layer_id))
       + (SELECT COUNT(*) FROM branch b WHERE b.layer_stack_id = ? AND NOT EXISTS (SELECT 1 FROM kept_node k WHERE k.kind = 'branch' AND k.node_id = b.branch_id))
       + (SELECT COUNT(*) FROM layer_stack s WHERE s.layer_stack_id = ? AND NOT EXISTS (SELECT 1 FROM kept_node k WHERE k.kind = 'stack' AND k.node_id = s.layer_stack_id)) AS cnt`,
      stack,
      stack,
      stack,
      stack,
    )
    .one().cnt;

  if (dryRun || count === 0) {
    return count;
  }

  sql.exec(
    `UPDATE store_totals
     SET logical = logical
       - (SELECT COALESCE(SUM(c.logical), 0) FROM "commit" c WHERE c.layer_stack_id = ? AND NOT EXISTS (SELECT 1 FROM kept_node k WHERE k.kind = 'commit' AND k.node_id = c.commit_id))
       - (SELECT COALESCE(SUM(l.logical), 0) FROM layer l WHERE l.layer_stack_id = ? AND NOT EXISTS (SELECT 1 FROM kept_node k WHERE k.kind = 'layer' AND k.node_id = l.layer_id))
     WHERE id = 1`,
    stack,
    stack,
  );

  sql.exec(
    `DELETE FROM "commit" WHERE layer_stack_id = ? AND NOT EXISTS (SELECT 1 FROM kept_node k WHERE k.kind = 'commit' AND k.node_id = "commit".commit_id)`,
    stack,
  );
  sql.exec(
    `DELETE FROM layer WHERE layer_stack_id = ? AND NOT EXISTS (SELECT 1 FROM kept_node k WHERE k.kind = 'layer' AND k.node_id = layer.layer_id)`,
    stack,
  );
  sql.exec(
    `DELETE FROM branch WHERE layer_stack_id = ? AND NOT EXISTS (SELECT 1 FROM kept_node k WHERE k.kind = 'branch' AND k.node_id = branch.branch_id)`,
    stack,
  );
  sql.exec(
    `DELETE FROM layer_stack WHERE layer_stack_id = ? AND NOT EXISTS (SELECT 1 FROM kept_node k WHERE k.kind = 'stack' AND k.node_id = layer_stack.layer_stack_id)`,
    stack,
  );
  sql.exec(
    `DELETE FROM layer_lineage WHERE layer_stack_id = ? AND NOT EXISTS (SELECT 1 FROM layer l WHERE l.layer_id = layer_lineage.layer_id)`,
    stack,
  );
  sql.exec(
    `DELETE FROM commit_lineage WHERE NOT EXISTS (SELECT 1 FROM "commit" c WHERE c.commit_id = commit_lineage.commit_id)`,
  );
  sql.exec(
    `DELETE FROM absorbed WHERE NOT EXISTS (SELECT 1 FROM commit_lineage cl WHERE cl.run = absorbed.run)`,
  );
  sql.exec(
    `DELETE FROM reach WHERE NOT EXISTS (SELECT 1 FROM layer_stack s WHERE s.layer_stack_id = reach.key) AND NOT EXISTS (SELECT 1 FROM commit_lineage cl WHERE cl.run = reach.key)`,
  );

  return count;
}
