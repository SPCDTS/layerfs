import {
  asRecord,
  bytesToHex,
  optionalHexBytes,
  requireHexBytes,
  StoreHttpError,
  toBytes,
  toOptBytes,
} from "./types";

export type GcIntentKind = "mount" | "init" | "merge" | "removal" | "compaction";
export type GcScopeKind = "store" | "project" | "branch";
export type Liveness = "live" | "uncertain" | "dead";

export interface GcIntentInput {
  op_id: Uint8Array;
  kind: GcIntentKind;
  scope_kind: GcScopeKind;
  scope_id: Uint8Array;
  project_id: Uint8Array | null;
  workspace: string | null;
  sandbox: string | null;
  machine: string | null;
  project: string | null;
  branch: string | null;
  owner_runtime: string | null;
  owner_boot: string | null;
  phase: string | null;
  machine_incarnation: string | null;
  sandbox_generation: string | null;
  uncertain: boolean;
}

export interface SuppliedPlaceView {
  machines?: Record<string, string>;
  sandboxes?: Record<string, { generation?: string | null; retired?: string | null }>;
}

const VALID_KINDS = new Set<GcIntentKind>(["mount", "init", "merge", "removal", "compaction"]);
const VALID_SCOPES = new Set<GcScopeKind>(["store", "project", "branch"]);
const DONE_RETAINED = 100;

function optString(v: unknown): string | null {
  return typeof v === "string" ? v : null;
}

export function parseGcIntent(raw: unknown): GcIntentInput {
  const obj = asRecord(raw, "intent");
  const opId = requireHexBytes(obj.op_id, 16, "intent.op_id");
  const kind = obj.kind as GcIntentKind;
  const scopeKind = obj.scope_kind as GcScopeKind;
  if (!VALID_KINDS.has(kind)) {
    throw new StoreHttpError(400, "invalid_input", "invalid gc_intent kind");
  }
  if (!VALID_SCOPES.has(scopeKind)) {
    throw new StoreHttpError(400, "invalid_input", "invalid gc_intent scope_kind");
  }
  const expectedLen = scopeKind === "store" ? 32 : 17;
  const scopeId = requireHexBytes(obj.scope_id, expectedLen, "intent.scope_id");
  if (scopeKind === "project" && scopeId[0] !== 0x31) {
    throw new StoreHttpError(400, "invalid_input", "project scope_id must have tag 0x31");
  }
  if (scopeKind === "branch" && scopeId[0] !== 0x11) {
    throw new StoreHttpError(400, "invalid_input", "branch scope_id must have tag 0x11");
  }
  const projectId = optionalHexBytes(obj.project_id, 17, "intent.project_id");
  let workspace: string | null = null;
  if (typeof obj.workspace === "string") {
    const ws = requireHexBytes(obj.workspace, 32, "intent.workspace");
    workspace = bytesToHex(ws);
  }
  return {
    op_id: opId,
    kind,
    scope_kind: scopeKind,
    scope_id: scopeId,
    project_id: projectId,
    workspace,
    sandbox: optString(obj.sandbox),
    machine: optString(obj.machine),
    project: optString(obj.project),
    branch: optString(obj.branch),
    owner_runtime: optString(obj.owner_runtime),
    owner_boot: optString(obj.owner_boot),
    phase: optString(obj.phase),
    machine_incarnation: optString(obj.machine_incarnation),
    sandbox_generation: optString(obj.sandbox_generation),
    uncertain: obj.uncertain === true,
  };
}

export function encodePlaceEvidence(
  inc: string | null,
  gen: string | null,
): string | null {
  const parts: string[] = [];
  if (inc && inc.length > 0 && !inc.includes(";")) {
    parts.push(`inc=${inc}`);
  }
  if (gen && gen.length > 0 && !gen.includes(";")) {
    parts.push(`gen=${gen}`);
  }
  return parts.length > 0 ? `place:v1;${parts.join(";")}` : null;
}

export function decodePlaceTokens(evidence: string | null): {
  machine_incarnation: string | null;
  sandbox_generation: string | null;
} {
  if (!evidence || !evidence.startsWith("place:v1;")) {
    return { machine_incarnation: null, sandbox_generation: null };
  }
  const rest = evidence.slice("place:v1;".length);
  let inc: string | null = null;
  let gen: string | null = null;
  for (const part of rest.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) {
      return { machine_incarnation: null, sandbox_generation: null };
    }
    const key = part.slice(0, eq);
    const val = part.slice(eq + 1);
    if (!val) {
      return { machine_incarnation: null, sandbox_generation: null };
    }
    if (key === "inc" && inc === null) {
      inc = val;
    } else if (key === "gen" && gen === null) {
      gen = val;
    } else {
      return { machine_incarnation: null, sandbox_generation: null };
    }
  }
  return { machine_incarnation: inc, sandbox_generation: gen };
}

function parseOrderedParts(
  text: string,
): { label: string; ms: bigint; nonce: string } | null {
  if (!text.startsWith("p1:")) {
    return null;
  }
  const rest = text.slice(3);
  const firstColon = rest.indexOf(":");
  if (firstColon <= 0) {
    return null;
  }
  const label = rest.slice(0, firstColon);
  const dot = label.indexOf(".");
  if (dot <= 0 || dot >= label.length - 1) {
    return null;
  }
  const tail = rest.slice(firstColon + 1);
  const secondColon = tail.indexOf(":");
  if (secondColon <= 0) {
    return null;
  }
  const msStr = tail.slice(0, secondColon);
  const nonce = tail.slice(secondColon + 1);
  if (!nonce || !/^\d+$/.test(msStr)) {
    return null;
  }
  return { label, ms: BigInt(msStr), nonce };
}

type PlaceOrder = "equal" | "older" | "newer" | "unordered" | "foreign";

function comparePlace(recorded: string, current: string): PlaceOrder {
  if (recorded === current) {
    return "equal";
  }
  const r = parseOrderedParts(recorded);
  const c = parseOrderedParts(current);
  if (r && c && r.label === c.label) {
    if (r.ms < c.ms) {
      return "older";
    }
    if (r.ms > c.ms) {
      return "newer";
    }
    return "unordered";
  }
  return "foreign";
}

export function evaluateSharedLiveness(
  intent: {
    machine: string | null;
    sandbox: string | null;
    machine_incarnation: string | null;
    sandbox_generation: string | null;
  },
  supplied: SuppliedPlaceView | undefined,
  fallbackMachine?: { machine: string; incarnation: string },
): Liveness {
  let currentInc: string | null = null;
  let currentGen: string | null = null;
  let retiredGen: string | null = null;

  if (supplied && intent.machine) {
    currentInc = supplied.machines?.[intent.machine] ?? null;
    if (intent.sandbox && supplied.sandboxes) {
      const sb = supplied.sandboxes[`${intent.machine}:${intent.sandbox}`];
      if (sb) {
        currentGen = sb.generation ?? null;
        retiredGen = sb.retired ?? null;
      }
    }
  }
  if (
    currentInc === null &&
    fallbackMachine &&
    intent.machine === fallbackMachine.machine
  ) {
    currentInc = fallbackMachine.incarnation;
  }

  let verdict: Liveness = "live";
  if (intent.machine_incarnation && currentInc) {
    const order = comparePlace(intent.machine_incarnation, currentInc);
    if (order === "older" || order === "newer" || order === "unordered") {
      verdict = "uncertain";
    }
  }
  if (verdict === "live" && intent.sandbox_generation) {
    if (currentGen) {
      const order = comparePlace(intent.sandbox_generation, currentGen);
      if (order === "equal") {
        if (retiredGen) {
          const retOrder = comparePlace(intent.sandbox_generation, retiredGen);
          if (retOrder === "equal" || retOrder === "older" || retOrder === "unordered") {
            verdict = "uncertain";
          }
        }
      } else if (order !== "foreign") {
        verdict = "uncertain";
      }
    } else if (retiredGen) {
      const retOrder = comparePlace(intent.sandbox_generation, retiredGen);
      if (retOrder !== "foreign") {
        verdict = "uncertain";
      }
    }
  }
  // On a shared Store (DO + R2), place proof is never auto-settled as dead.
  return verdict;
}

interface StoredIntentRow {
  op_id: Uint8Array;
  kind: GcIntentKind;
  scope_kind: GcScopeKind;
  scope_id: Uint8Array;
  workspace: string | null;
  sandbox: string | null;
  machine: string | null;
  project: string | null;
  branch: string | null;
  owner_runtime: string | null;
  owner_boot: string | null;
  state: string;
  uncertain: boolean;
  phase: string | null;
  machine_incarnation: string | null;
  sandbox_generation: string | null;
}

function mapStoredIntent(r: {
  op_id: ArrayBuffer;
  kind: string;
  scope_kind: string;
  scope_id: ArrayBuffer;
  workspace: string | null;
  sandbox: string | null;
  machine: string | null;
  project: string | null;
  branch: string | null;
  owner_runtime: string | null;
  owner_boot: string | null;
  state: string;
  uncertain: number;
  phase: string | null;
  evidence: string | null;
}): StoredIntentRow {
  const tokens = decodePlaceTokens(r.evidence);
  return {
    op_id: toBytes(r.op_id),
    kind: r.kind as GcIntentKind,
    scope_kind: r.scope_kind as GcScopeKind,
    scope_id: toBytes(r.scope_id),
    workspace: r.workspace,
    sandbox: r.sandbox,
    machine: r.machine,
    project: r.project,
    branch: r.branch,
    owner_runtime: r.owner_runtime,
    owner_boot: r.owner_boot,
    state: r.state,
    uncertain: r.state === "uncertain" || r.uncertain !== 0,
    phase: r.phase,
    machine_incarnation: tokens.machine_incarnation,
    sandbox_generation: tokens.sandbox_generation,
  };
}

const INTENT_COLS =
  "op_id, kind, scope_kind, scope_id, workspace, sandbox, machine, project, branch, owner_runtime, owner_boot, state, uncertain, phase, evidence";

export function queryScopeConflicts(
  sql: SqlStorage,
  scopeKind: GcScopeKind,
  scopeId: Uint8Array,
  projectId: Uint8Array | null,
  projectName: string | null,
  branchName: string | null,
  kind: GcIntentKind,
  opId: Uint8Array,
): StoredIntentRow[] {
  const shared = kind === "mount" || kind === "init" || kind === "merge";
  const kindFilter = shared ? "AND kind IN ('removal', 'compaction')" : "";
  let rawRows: Array<Parameters<typeof mapStoredIntent>[0]> = [];

  if (scopeKind === "store") {
    rawRows = sql
      .exec<Parameters<typeof mapStoredIntent>[0]>(
        `SELECT ${INTENT_COLS} FROM gc_intent WHERE state <> 'done' AND op_id <> ? ${kindFilter}`,
        opId,
      )
      .toArray();
  } else if (scopeKind === "project") {
    rawRows = sql
      .exec<Parameters<typeof mapStoredIntent>[0]>(
        `SELECT ${INTENT_COLS} FROM gc_intent
         WHERE state <> 'done' ${kindFilter}
           AND (
             scope_kind = 'store'
             OR (scope_kind = 'project' AND scope_id = ?)
             OR (scope_kind = 'branch' AND (
               (? IS NOT NULL AND project = ?)
               OR scope_id IN (SELECT branch_id FROM branch WHERE layer_stack_id = ?)
             ))
           )
           AND op_id <> ?`,
        scopeId,
        projectName,
        projectName,
        scopeId,
        opId,
      )
      .toArray();
  } else {
    rawRows = sql
      .exec<Parameters<typeof mapStoredIntent>[0]>(
        `SELECT ${INTENT_COLS} FROM gc_intent
         WHERE state <> 'done' ${kindFilter}
           AND (
             scope_kind = 'store'
             OR (scope_kind = 'project' AND ? IS NOT NULL AND scope_id = ?)
             OR (scope_kind = 'branch' AND scope_id = ?)
           )
           AND op_id <> ?`,
        projectId,
        projectId,
        scopeId,
        opId,
      )
      .toArray();
  }

  let mapped = rawRows.map(mapStoredIntent);
  if (kind === "merge" && branchName !== null) {
    mapped = mapped.filter(
      (other) => other.kind !== "merge" || other.branch === null || other.branch === branchName,
    );
  }
  return mapped;
}

export function throwConflictError(
  conflicts: readonly StoredIntentRow[],
  supplied?: SuppliedPlaceView,
  fallbackMachine?: { machine: string; incarnation: string },
): never {
  const annotated = conflicts.map((c) => {
    const lv = evaluateSharedLiveness(c, supplied, fallbackMachine);
    return { ...c, effectiveUncertain: c.uncertain || lv === "uncertain" };
  });

  const unresolved = annotated.find((c) => c.effectiveUncertain);
  if (unresolved) {
    throw new StoreHttpError(409, "unresolved", "unresolved gc_intent conflict", {
      conflict: {
        kind: unresolved.kind,
        scope_kind: unresolved.scope_kind,
        entity:
          unresolved.branch ??
          unresolved.project ??
          (unresolved.scope_kind === "store" ? "store" : bytesToHex(unresolved.scope_id)),
        phase: unresolved.phase,
        op: bytesToHex(unresolved.op_id),
        uncertain: true,
      },
    });
  }

  const mounts = annotated.filter((c) => c.kind === "mount");
  if (mounts.length > 0) {
    throw new StoreHttpError(409, "mounts_active", "active mount holds scope", {
      holders: mounts.map((m) => ({
        kind: m.kind,
        entity: m.branch ?? m.project ?? bytesToHex(m.scope_id),
        workspace: m.workspace,
        sandbox: m.sandbox,
        machine: m.machine,
        op: bytesToHex(m.op_id),
      })),
    });
  }

  const first = annotated[0];
  throw new StoreHttpError(409, "busy_op", "conflicting operation active", {
    conflict: {
      kind: first.kind,
      scope_kind: first.scope_kind,
      entity:
        first.branch ??
        first.project ??
        (first.scope_kind === "store" ? "store" : bytesToHex(first.scope_id)),
      phase: first.phase,
      op: bytesToHex(first.op_id),
      uncertain: false,
    },
  });
}

export function validateIntentScope(sql: SqlStorage, intent: GcIntentInput): void {
  if (intent.scope_kind === "store") {
    return;
  }
  if (intent.scope_kind === "project") {
    if (intent.kind !== "mount") {
      return;
    }
    const rows = sql
      .exec<{ layer_stack_id: ArrayBuffer }>(
        `SELECT layer_stack_id FROM layer_stack
         WHERE layer_stack_id = ?
           AND NOT EXISTS (SELECT 1 FROM layer_stack_retired r WHERE r.layer_stack_id = layer_stack.layer_stack_id)`,
        intent.scope_id,
      )
      .toArray();
    if (rows.length === 0) {
      throw new StoreHttpError(404, "missing_layer_stack", "project not found");
    }
    return;
  }

  const branchRows = sql
    .exec<{ layer_stack_id: ArrayBuffer }>(
      `SELECT layer_stack_id FROM branch
       WHERE branch_id = ?
         AND NOT EXISTS (SELECT 1 FROM branch_retired r WHERE r.branch_id = branch.branch_id)
         AND NOT EXISTS (SELECT 1 FROM layer_stack_retired s WHERE s.layer_stack_id = branch.layer_stack_id)`,
      intent.scope_id,
    )
    .toArray();
  if (branchRows.length === 0) {
    throw new StoreHttpError(404, "missing_branch", "branch not found");
  }
  const stackId = toBytes(branchRows[0].layer_stack_id);
  const stackRows = sql
    .exec<{ layer_stack_id: ArrayBuffer }>(
      `SELECT layer_stack_id FROM layer_stack
       WHERE layer_stack_id = ?
         AND NOT EXISTS (SELECT 1 FROM layer_stack_retired s WHERE s.layer_stack_id = layer_stack.layer_stack_id)`,
      stackId,
    )
    .toArray();
  if (stackRows.length === 0) {
    throw new StoreHttpError(404, "missing_layer_stack", "project not found");
  }
}

export function insertGcIntent(
  sql: SqlStorage,
  intent: GcIntentInput,
  nowMs: number,
  supplied?: SuppliedPlaceView,
): Record<string, unknown> {
  validateIntentScope(sql, intent);
  const conflicts = queryScopeConflicts(
    sql,
    intent.scope_kind,
    intent.scope_id,
    intent.project_id,
    intent.project,
    intent.branch,
    intent.kind,
    intent.op_id,
  );
  if (conflicts.length > 0) {
    throwConflictError(conflicts, supplied);
  }

  const state = intent.uncertain ? "uncertain" : "live";
  const uncertainInt = intent.uncertain ? 1 : 0;
  const evidence = encodePlaceEvidence(intent.machine_incarnation, intent.sandbox_generation);

  const existing = sql
    .exec<{ state: string }>("SELECT state FROM gc_intent WHERE op_id = ?", intent.op_id)
    .toArray();
  if (existing.length > 0 && existing[0].state === "done") {
    throw new StoreHttpError(409, "conflict", "gc intent op released as done");
  }

  if (existing.length > 0) {
    sql.exec(
      `UPDATE gc_intent SET
        kind = ?, scope_kind = ?, scope_id = ?, workspace = ?, sandbox = ?,
        machine = ?, project = ?, branch = ?, owner_runtime = ?, owner_boot = ?,
        state = ?, uncertain = ?, phase = ?, evidence = ?, updated_ms = ?
       WHERE op_id = ?`,
      intent.kind,
      intent.scope_kind,
      intent.scope_id,
      intent.workspace,
      intent.sandbox,
      intent.machine,
      intent.project,
      intent.branch,
      intent.owner_runtime,
      intent.owner_boot,
      state,
      uncertainInt,
      intent.phase,
      evidence,
      nowMs,
      intent.op_id,
    );
  } else {
    sql.exec(
      `INSERT INTO gc_intent (
        op_id, kind, scope_kind, scope_id, workspace, sandbox, machine,
        project, branch, owner_runtime, owner_boot, state, uncertain, phase,
        evidence, updated_ms
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      intent.op_id,
      intent.kind,
      intent.scope_kind,
      intent.scope_id,
      intent.workspace,
      intent.sandbox,
      intent.machine,
      intent.project,
      intent.branch,
      intent.owner_runtime,
      intent.owner_boot,
      state,
      uncertainInt,
      intent.phase,
      evidence,
      nowMs,
    );
  }

  return {
    op_id: bytesToHex(intent.op_id),
    kind: intent.kind,
    scope_kind: intent.scope_kind,
    scope_id: bytesToHex(intent.scope_id),
    workspace: intent.workspace,
    sandbox: intent.sandbox,
    machine: intent.machine,
    project: intent.project,
    branch: intent.branch,
    owner_runtime: intent.owner_runtime,
    owner_boot: intent.owner_boot,
    state,
    uncertain: uncertainInt,
    phase: intent.phase,
    evidence,
    updated_ms: nowMs,
  };
}

export function releaseGcIntent(sql: SqlStorage, opId: Uint8Array): boolean {
  const deleted = sql
    .exec<{ op_id: ArrayBuffer }>(
      "DELETE FROM gc_intent WHERE op_id = ? AND state <> 'done' RETURNING op_id",
      opId,
    )
    .toArray();
  return deleted.length > 0;
}

export function markGcIntentUncertain(
  sql: SqlStorage,
  opId: Uint8Array,
  nowMs: number,
): boolean {
  const updated = sql
    .exec<{ op_id: ArrayBuffer }>(
      "UPDATE gc_intent SET state = 'uncertain', uncertain = 1, updated_ms = ? WHERE op_id = ? AND state <> 'done' RETURNING op_id",
      nowMs,
      opId,
    )
    .toArray();
  return updated.length > 0;
}

export function releaseGcIntentDone(
  sql: SqlStorage,
  opId: Uint8Array,
  evidence: string,
  nowMs: number,
): { retained: boolean; stamp: number; scopeKind?: string; scopeIdHex?: string } {
  const existing = sql
    .exec<{ scope_kind: string; scope_id: ArrayBuffer }>(
      "SELECT scope_kind, scope_id FROM gc_intent WHERE op_id = ? AND state <> 'done'",
      opId,
    )
    .toArray();
  if (existing.length === 0) {
    return { retained: false, stamp: 0 };
  }
  const { scope_kind, scope_id } = existing[0];
  const scopeBytes = toBytes(scope_id);

  const newestRow = sql
    .exec<{ newest: number | null }>(
      "SELECT MAX(updated_ms) AS newest FROM gc_intent WHERE state = 'done' AND scope_kind = ? AND scope_id = ?",
      scope_kind,
      scopeBytes,
    )
    .one();
  const stamp = newestRow.newest !== null ? Math.max(nowMs, newestRow.newest + 1) : nowMs;

  sql.exec(
    `UPDATE gc_intent SET
      state = 'done',
      uncertain = 0,
      owner_runtime = NULL,
      owner_boot = NULL,
      evidence = ?,
      updated_ms = ?
     WHERE op_id = ? AND state <> 'done'`,
    evidence,
    stamp,
    opId,
  );

  sql.exec(
    `DELETE FROM gc_intent
     WHERE state = 'done' AND scope_kind = ? AND scope_id = ?
       AND op_id <> ?
       AND op_id NOT IN (
         SELECT op_id FROM gc_intent
         WHERE state = 'done' AND scope_kind = ? AND scope_id = ?
         ORDER BY updated_ms DESC, op_id DESC
         LIMIT ?
       )`,
    scope_kind,
    scopeBytes,
    opId,
    scope_kind,
    scopeBytes,
    DONE_RETAINED,
  );

  return {
    retained: true,
    stamp,
    scopeKind: scope_kind,
    scopeIdHex: bytesToHex(scopeBytes),
  };
}

export function reconcileMachineIntents(
  sql: SqlStorage,
  machine: string,
  incarnation: string,
): {
  machine: string;
  incarnation: string;
  settled: string[];
  held: number;
  uncertain: number;
} {
  if (!machine || !incarnation) {
    throw new StoreHttpError(400, "invalid_input", "GC machine authority required");
  }
  const rows = sql
    .exec<Parameters<typeof mapStoredIntent>[0]>(
      `SELECT ${INTENT_COLS} FROM gc_intent WHERE state <> 'done' AND machine = ?`,
      machine,
    )
    .toArray()
    .map(mapStoredIntent);

  const settled: string[] = [];
  let held = 0;
  let uncertain = 0;

  for (const intent of rows) {
    const lv = evaluateSharedLiveness(intent, undefined, { machine, incarnation });
    if (lv === "dead" && !intent.uncertain) {
      releaseGcIntent(sql, intent.op_id);
      settled.push(bytesToHex(intent.op_id));
    } else {
      held += 1;
      if (intent.uncertain || lv === "uncertain") {
        uncertain += 1;
      }
    }
  }

  return { machine, incarnation, settled, held, uncertain };
}

export function readNodeMarkers(
  sql: SqlStorage,
  stack: Uint8Array,
  node: Uint8Array,
): { serial: number; markers: Array<{ path_b64: string; frontier_serial: number; removed_ms: number }> } | null {
  const rows = sql
    .exec<{
      history_serial: number;
      path: ArrayBuffer | null;
      frontier_serial: number | null;
      removed_ms: number | null;
    }>(
      `SELECT n.history_serial, m.path, m.frontier_serial, m.removed_ms
       FROM (
         SELECT history_serial FROM "commit" WHERE commit_id = ?
         UNION ALL
         SELECT history_serial FROM layer WHERE layer_id = ?
         LIMIT 1
       ) n
       LEFT JOIN path_removed m ON m.layer_stack_id = ?
       ORDER BY m.path`,
      node,
      node,
      stack,
    )
    .toArray();
  if (rows.length === 0) {
    return null;
  }
  const serial = rows[0].history_serial;
  const markers: Array<{ path_b64: string; frontier_serial: number; removed_ms: number }> = [];
  for (const r of rows) {
    const pathBytes = toOptBytes(r.path);
    if (pathBytes !== null && r.frontier_serial !== null && r.removed_ms !== null) {
      let bin = "";
      for (let i = 0; i < pathBytes.length; i++) {
        bin += String.fromCharCode(pathBytes[i]);
      }
      markers.push({
        path_b64: btoa(bin),
        frontier_serial: r.frontier_serial,
        removed_ms: r.removed_ms,
      });
    }
  }
  return { serial, markers };
}
