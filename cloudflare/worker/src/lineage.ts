import { bytesToHex, StoreHttpError, toBytes, toOptBytes } from "./types";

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

export function recordCommitLineage(
  sql: SqlStorage,
  id: Uint8Array,
  parent: Uint8Array | null,
  baseLayer: Uint8Array,
  secondParent: Uint8Array | null,
): void {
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
  const targetRunHex = bytesToHex(targetLine.run);
  let current = getCommitLine(sql, head);
  while (true) {
    if (current.depth < targetLine.depth) {
      return false;
    }
    if (bytesToHex(current.run) === targetRunHex) {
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
  const aHex = bytesToHex(ancestor);
  const dHex = bytesToHex(descendant);
  if (aHex === dHex) {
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
  if (bytesToHex(a.stack) !== bytesToHex(d.stack)) {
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
  const aRunHex = bytesToHex(a.line.run);
  return explore(sql, d.line.run, d.line.depth, absorbed, (seg) => {
    return bytesToHex(seg.run) === aRunHex && seg.lo < a.line.depth && a.line.depth <= seg.hi;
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
    const nextFrontier: Array<{ kind: string; id: Uint8Array }> = [];
    const enqueue = (
      stack: Uint8Array,
      kind: "commit" | "layer" | "branch",
      nodeId: Uint8Array | null,
      serial: number,
    ): void => {
      if (!nodeId) {
        return;
      }
      const inserted = sql
        .exec<{ node_id: ArrayBuffer }>(
          "INSERT OR IGNORE INTO kept_node (layer_stack_id, kind, node_id, serial) VALUES (?, ?, ?, ?) RETURNING node_id",
          stack,
          kind,
          nodeId,
          serial,
        )
        .toArray();
      if (inserted.length > 0) {
        nextFrontier.push({ kind, id: nodeId });
      }
    };

    for (const item of frontier) {
      if (item.kind === "branch") {
        const rows = sql
          .exec<{
            layer_stack_id: ArrayBuffer;
            base_layer_id: ArrayBuffer;
            head_commit_id: ArrayBuffer | null;
            forked_from_id: ArrayBuffer | null;
          }>(
            "SELECT layer_stack_id, base_layer_id, head_commit_id, forked_from_id FROM branch WHERE branch_id = ?",
            item.id,
          )
          .toArray();
        if (rows.length === 0) {
          continue;
        }
        const b = rows[0];
        const stack = toBytes(b.layer_stack_id);
        const baseLayer = toBytes(b.base_layer_id);
        const headCommit = toOptBytes(b.head_commit_id);
        const forkedFrom = toOptBytes(b.forked_from_id);

        const baseSerial = nodeHistorySerial(sql, baseLayer) ?? 0;
        enqueue(stack, "layer", baseLayer, baseSerial);
        if (headCommit) {
          enqueue(stack, "commit", headCommit, nodeHistorySerial(sql, headCommit) ?? 0);
        }
        if (forkedFrom) {
          if (forkedFrom[0] === 0x12) {
            enqueue(stack, "commit", forkedFrom, nodeHistorySerial(sql, forkedFrom) ?? 0);
          } else if (forkedFrom[0] === 0x32) {
            enqueue(stack, "layer", forkedFrom, nodeHistorySerial(sql, forkedFrom) ?? 0);
          }
        }
      } else if (item.kind === "layer") {
        const rows = sql
          .exec<{
            layer_stack_id: ArrayBuffer;
            parent_layer_id: ArrayBuffer | null;
            source_branch_id: ArrayBuffer | null;
            source_commit_id: ArrayBuffer | null;
          }>(
            "SELECT layer_stack_id, parent_layer_id, source_branch_id, source_commit_id FROM layer WHERE layer_id = ?",
            item.id,
          )
          .toArray();
        if (rows.length === 0) {
          continue;
        }
        const l = rows[0];
        const stack = toBytes(l.layer_stack_id);
        const parentLayer = toOptBytes(l.parent_layer_id);
        const sourceBranch = toOptBytes(l.source_branch_id);
        const sourceCommit = toOptBytes(l.source_commit_id);
        if (parentLayer) {
          enqueue(stack, "layer", parentLayer, nodeHistorySerial(sql, parentLayer) ?? 0);
        }
        if (sourceCommit) {
          enqueue(stack, "commit", sourceCommit, nodeHistorySerial(sql, sourceCommit) ?? 0);
        }
        if (sourceBranch) {
          enqueue(stack, "branch", sourceBranch, 0);
        }
      } else if (item.kind === "commit") {
        const rows = sql
          .exec<{
            layer_stack_id: ArrayBuffer;
            parent_commit_id: ArrayBuffer | null;
            base_layer_id: ArrayBuffer;
            second_parent_id: ArrayBuffer | null;
            branch_id: ArrayBuffer | null;
            merged_from_id: ArrayBuffer | null;
            displaced_id: ArrayBuffer | null;
          }>(
            `SELECT layer_stack_id, parent_commit_id, base_layer_id, second_parent_id, branch_id, merged_from_id, displaced_id
             FROM "commit" WHERE commit_id = ?`,
            item.id,
          )
          .toArray();
        if (rows.length === 0) {
          continue;
        }
        const c = rows[0];
        const stack = toBytes(c.layer_stack_id);
        const baseLayer = toBytes(c.base_layer_id);
        enqueue(stack, "layer", baseLayer, nodeHistorySerial(sql, baseLayer) ?? 0);
        const parent = toOptBytes(c.parent_commit_id);
        if (parent) {
          enqueue(stack, "commit", parent, nodeHistorySerial(sql, parent) ?? 0);
        }
        const branch = toOptBytes(c.branch_id);
        if (branch) {
          enqueue(stack, "branch", branch, 0);
        }
        for (const extra of [
          toOptBytes(c.second_parent_id),
          toOptBytes(c.merged_from_id),
          toOptBytes(c.displaced_id),
        ]) {
          if (extra) {
            if (extra[0] === 0x12) {
              enqueue(stack, "commit", extra, nodeHistorySerial(sql, extra) ?? 0);
            } else if (extra[0] === 0x32) {
              enqueue(stack, "layer", extra, nodeHistorySerial(sql, extra) ?? 0);
            }
          }
        }
      }
    }

    frontier = nextFrontier;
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
