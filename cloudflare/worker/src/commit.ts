import { appendChange } from "./changelog";
import {
  getCommitByAttempt,
  insertBindingHintBlocks,
  parseAndCheckCommitMeta,
} from "./commit_meta";
import { deriveCommitId } from "./hash";
import { enforcePublishLane, holdLane, passLane } from "./lane";
import { nextHistorySerial, recordCommitLineage } from "./lineage";
import { applyValidatedPublication, validatePublicationInput } from "./publish";
import {
  getCfStoreMeta,
  getHistoryMeta,
  requireInitialized,
} from "./schema";
import {
  asRecord,
  BindingHintBlockInput,
  bytesToB64,
  bytesToHex,
  ChangeEntry,
  optionalHexBytes,
  optionalInt,
  PublicationInput,
  requireHexBytes,
  requireInt,
  StoreHttpError,
  toBytes,
  toOptBytes,
} from "./types";

export { getCommitByAttempt, holdLane, passLane };

class FusedRaceAbort extends Error {
  readonly reason: string;
  readonly lost?: string[];

  constructor(reason: string, lost?: string[]) {
    super(reason);
    this.reason = reason;
    this.lost = lost;
  }
}

class FusedConflictAbort extends Error {
  readonly reason: string;

  constructor(reason: string) {
    super(reason);
    this.reason = reason;
  }
}

export function parsePublicationInput(raw: Record<string, unknown>): PublicationInput {
  const packs = Array.isArray(raw.packs) ? (raw.packs as PublicationInput["packs"]) : [];
  const objects = Array.isArray(raw.objects)
    ? (raw.objects as PublicationInput["objects"])
    : [];
  const inode_values = Array.isArray(raw.inode_values)
    ? (raw.inode_values as PublicationInput["inode_values"])
    : [];
  const signatures = Array.isArray(raw.signatures)
    ? (raw.signatures as PublicationInput["signatures"])
    : [];
  const release_ordinals =
    raw.release_ordinals && typeof raw.release_ordinals === "object"
      ? (raw.release_ordinals as { first: number; count: number })
      : null;
  return { packs, objects, inode_values, signatures, release_ordinals };
}

export function publishBatch(
  sql: SqlStorage,
  rawBody: unknown,
  nowMs: number,
): {
  lost: string[];
  head_seq: number;
  incarnation: number;
  change_entries: ChangeEntry[];
} {
  const body = asRecord(rawBody, "publish");
  const { historyMeta } = requireInitialized(sql);
  const reqInc = optionalInt(body.catalog_incarnation, "catalog_incarnation");
  if (reqInc !== null && reqInc !== historyMeta.catalog_incarnation) {
    throw new StoreHttpError(409, "stale_store", "catalog incarnation mismatch");
  }
  const laneToken = typeof body.lane_token === "string" ? body.lane_token : null;
  enforcePublishLane(sql, laneToken, nowMs);

  const pubInput = parsePublicationInput(body);
  const validated = validatePublicationInput(pubInput);
  const applied = applyValidatedPublication(sql, validated, nowMs, true);
  const updatedMeta = getCfStoreMeta(sql)!;

  return {
    lost: applied.lost,
    head_seq: updatedMeta.head_seq,
    incarnation: historyMeta.catalog_incarnation,
    change_entries: applied.changeEntry ? [applied.changeEntry] : [],
  };
}

export function runFusedCommit(
  ctx: DurableObjectState,
  rawBody: unknown,
  nowMs: number,
): { status: number; body: Record<string, unknown>; incarnation: number; headSeq: number } {
  const body = asRecord(rawBody, "commit/fused");
  const sql = ctx.storage.sql;

  const { cfMeta, historyMeta } = requireInitialized(sql);
  const reqInc = requireInt(body.catalog_incarnation, "catalog_incarnation");
  if (reqInc !== historyMeta.catalog_incarnation) {
    return {
      status: 409,
      incarnation: historyMeta.catalog_incarnation,
      headSeq: cfMeta.head_seq,
      body: {
        outcome: "stale_store",
        head_seq: cfMeta.head_seq,
        incarnation: historyMeta.catalog_incarnation,
        change_entries: [],
      },
    };
  }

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
  const laneToken = typeof body.lane_token === "string" ? body.lane_token : null;
  const clientCommitId = optionalHexBytes(body.commit_id, 33, "commit_id");
  const meta = parseAndCheckCommitMeta(body.meta);
  if (!meta.attempt) {
    throw new StoreHttpError(400, "invalid_input", "fused commit requires meta.attempt");
  }

  const expectedNode = expectedHead ?? expectedBase;
  if (
    secondParent !== null ||
    bytesToHex(candidateRoot) === bytesToHex(expectedRoot) ||
    (requiredHead !== null && bytesToHex(requiredHead) !== bytesToHex(expectedNode))
  ) {
    return {
      status: 409,
      incarnation: historyMeta.catalog_incarnation,
      headSeq: cfMeta.head_seq,
      body: {
        outcome: "race",
        reason: "precondition",
        head_seq: cfMeta.head_seq,
        incarnation: historyMeta.catalog_incarnation,
        change_entries: [],
      },
    };
  }

  const rawTail =
    body.tail !== undefined && body.tail !== null
      ? parsePublicationInput(asRecord(body.tail, "tail"))
      : null;
  const validatedTail = rawTail ? validatePublicationInput(rawTail) : null;
  const hintBlocks = Array.isArray(body.binding_hint_blocks)
    ? (body.binding_hint_blocks as BindingHintBlockInput[])
    : [];

  try {
    const result = ctx.storage.transactionSync(() => {
      const innerCf = getCfStoreMeta(sql)!;
      const innerHist = getHistoryMeta(sql)!;
      if (reqInc !== innerHist.catalog_incarnation) {
        return {
          status: 409,
          body: {
            outcome: "stale_store",
            head_seq: innerCf.head_seq,
            incarnation: innerHist.catalog_incarnation,
            change_entries: [],
          },
        };
      }

      enforcePublishLane(sql, laneToken, nowMs);

      // Strict attempt uniqueness: NEVER replay committed!
      const dupAttempt = sql
        .exec<{ commit_id: ArrayBuffer }>(
          'SELECT commit_id FROM "commit" WHERE attempt = ?',
          meta.attempt,
        )
        .toArray();
      if (dupAttempt.length > 0) {
        return {
          status: 409,
          body: {
            outcome: "race",
            reason: "duplicate_attempt",
            head_seq: innerCf.head_seq,
            incarnation: innerHist.catalog_incarnation,
            change_entries: [],
          },
        };
      }

      const branchRows = sql
        .exec<{
          layer_stack_id: ArrayBuffer;
          base_layer_id: ArrayBuffer;
          head_commit_id: ArrayBuffer | null;
          scope_id: ArrayBuffer;
          profile_id: ArrayBuffer;
          base_root_id: ArrayBuffer;
          head_root_id: ArrayBuffer | null;
          head_stack_id: ArrayBuffer | null;
          head_base_layer_id: ArrayBuffer | null;
          epoch: number | null;
        }>(
          `SELECT b.layer_stack_id, b.base_layer_id, b.head_commit_id,
                  s.scope_id, s.profile_id, l.root_id AS base_root_id,
                  c.root_id AS head_root_id, c.layer_stack_id AS head_stack_id,
                  c.base_layer_id AS head_base_layer_id,
                  (SELECT p.epoch FROM project_epoch p WHERE p.layer_stack_id = b.layer_stack_id) AS epoch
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

      if (branchRows.length === 0) {
        return {
          status: 404,
          body: {
            outcome: "conflict",
            reason: "missing_branch",
            head_seq: innerCf.head_seq,
            incarnation: innerHist.catalog_incarnation,
            change_entries: [],
          },
        };
      }

      const b = branchRows[0];
      if (b.epoch === null) {
        return {
          status: 409,
          body: {
            outcome: "conflict",
            reason: "project_epoch_missing",
            head_seq: innerCf.head_seq,
            incarnation: innerHist.catalog_incarnation,
            change_entries: [],
          },
        };
      }

      const stackId = toBytes(b.layer_stack_id);
      const actualBase = toBytes(b.base_layer_id);
      const actualHead = toOptBytes(b.head_commit_id);
      const baseRoot = toBytes(b.base_root_id);

      if (
        bytesToHex(toBytes(b.profile_id)) !== bytesToHex(profile) ||
        bytesToHex(toBytes(b.scope_id)) !== bytesToHex(scope)
      ) {
        return {
          status: 409,
          body: {
            outcome: "conflict",
            reason: "commit_context",
            head_seq: innerCf.head_seq,
            incarnation: innerHist.catalog_incarnation,
            change_entries: [],
          },
        };
      }

      const baseMatches = bytesToHex(actualBase) === bytesToHex(expectedBase);
      const headMatches =
        (actualHead === null && expectedHead === null) ||
        (actualHead !== null &&
          expectedHead !== null &&
          bytesToHex(actualHead) === bytesToHex(expectedHead));
      const moved = !baseMatches || !headMatches;
      const answered = actualHead ?? actualBase;
      const refused =
        (moved && (!force || !baseMatches)) ||
        (requiredHead !== null && bytesToHex(requiredHead) !== bytesToHex(answered));

      if (refused) {
        return {
          status: 409,
          body: {
            outcome: "head_moved",
            expected_head: expectedHead ? bytesToHex(expectedHead) : null,
            actual_head: actualHead ? bytesToHex(actualHead) : null,
            expected_base: bytesToHex(expectedBase),
            actual_base: bytesToHex(actualBase),
            head_seq: innerCf.head_seq,
            incarnation: innerHist.catalog_incarnation,
            change_entries: [],
          },
        };
      }

      const rootOfHead = (head: Uint8Array | null): Uint8Array => {
        if (head === null) {
          return baseRoot;
        }
        if (actualHead !== null && bytesToHex(head) === bytesToHex(actualHead)) {
          if (!b.head_root_id) {
            throw new StoreHttpError(500, "integrity", "Branch head Commit missing");
          }
          return toBytes(b.head_root_id);
        }
        const rows = sql
          .exec<{ root_id: ArrayBuffer; layer_stack_id: ArrayBuffer; base_layer_id: ArrayBuffer }>(
            'SELECT root_id, layer_stack_id, base_layer_id FROM "commit" WHERE commit_id = ?',
            head,
          )
          .toArray();
        if (rows.length === 0) {
          throw new StoreHttpError(409, "integrity", "expected_head commit missing");
        }
        if (
          bytesToHex(toBytes(rows[0].layer_stack_id)) !== bytesToHex(stackId) ||
          bytesToHex(toBytes(rows[0].base_layer_id)) !== bytesToHex(actualBase)
        ) {
          throw new StoreHttpError(409, "integrity", "expected_head ownership mismatch");
        }
        return toBytes(rows[0].root_id);
      };

      if (bytesToHex(rootOfHead(expectedHead)) !== bytesToHex(expectedRoot)) {
        return {
          status: 409,
          body: {
            outcome: "conflict",
            reason: "expected_root_mismatch",
            head_seq: innerCf.head_seq,
            incarnation: innerHist.catalog_incarnation,
            change_entries: [],
          },
        };
      }

      const currentRoot = rootOfHead(actualHead);
      if (bytesToHex(candidateRoot) === bytesToHex(currentRoot)) {
        return {
          status: 200,
          body: {
            outcome: "up_to_date",
            head: actualHead ? bytesToHex(actualHead) : null,
            root: bytesToHex(currentRoot),
            head_seq: innerCf.head_seq,
            incarnation: innerHist.catalog_incarnation,
            change_entries: [],
          },
        };
      }

      let pubPayload: Record<string, unknown> | null = null;
      if (validatedTail) {
        const applied = applyValidatedPublication(sql, validatedTail, nowMs, false);
        if (applied.lost.length > 0) {
          throw new FusedRaceAbort("publication_lost", applied.lost);
        }
        pubPayload = {
          packs: validatedTail.packs.map((p) => ({
            pack_id: p.packId,
            domain: p.domain,
            digest: p.digestHex,
            length: p.length,
            directory_b64: p.directoryB64,
          })),
          objects: validatedTail.objects.map((o) => {
            const loc = sql
              .exec<{ ancestors: ArrayBuffer | null }>(
                "SELECT ancestors FROM object_location WHERE object_id = ?",
                o.objectId,
              )
              .one();
            const anc = toOptBytes(loc.ancestors);
            return {
              object_id: o.objectHex,
              role: o.role,
              canonical_length: o.canonicalLength,
              pack_id: o.packId,
              group_number: o.groupNumber,
              record_number: o.recordNumber,
              ancestors_b64: anc ? bytesToB64(anc) : null,
            };
          }),
          inode_values: validatedTail.inodeValues.map((v) => ({
            first_ordinal: v.firstOrdinal,
            last_ordinal: v.lastOrdinal,
            body_b64: v.bodyB64,
          })),
          signatures: validatedTail.signatures.map((s) => ({
            slot: s.slot,
            stamp: s.stamp,
            object_id: s.objectHex,
            signature: s.signatureHex,
          })),
          release_ordinals: validatedTail.releaseOrdinals,
        };
      }

      const insertedHints = insertBindingHintBlocks(sql, hintBlocks);

      const displaced = moved && actualHead !== null ? actualHead : null;
      const createdMs = meta.timeMs ?? nowMs;
      const commitId = deriveCommitId({
        root: candidateRoot,
        parent: expectedHead,
        baseLayer: expectedBase,
        secondParent: null,
        branch: branchId,
        viaCode: meta.via,
        message: meta.message,
        mergedFrom: meta.mergedFrom,
        displaced,
        attempt: meta.attempt,
        author: meta.author,
      });

      if (clientCommitId && bytesToHex(clientCommitId) !== bytesToHex(commitId)) {
        throw new StoreHttpError(400, "integrity", "commit_id does not match derived CommitId");
      }

      const existingCommit = sql
        .exec<{ commit_id: ArrayBuffer }>(
          'SELECT commit_id FROM "commit" WHERE commit_id = ?',
          commitId,
        )
        .toArray();
      if (existingCommit.length > 0) {
        throw new FusedRaceAbort("commit_exists");
      }

      const historySerial = nextHistorySerial(sql);
      sql.exec(
        `INSERT INTO "commit" (
          commit_id, layer_stack_id, root_id, parent_commit_id, base_layer_id,
          second_parent_id, branch_id, via, message, merged_from_id, created_ms,
          logical, new_canonical, new_stored, new_metadata, lww, displaced_id,
          history_serial, attempt, author
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        commitId,
        stackId,
        candidateRoot,
        expectedHead,
        expectedBase,
        null,
        branchId,
        meta.via,
        meta.message,
        meta.mergedFrom,
        createdMs,
        meta.logical,
        meta.newCanonical,
        meta.newStored,
        meta.newMetadata,
        meta.lww,
        displaced,
        historySerial,
        meta.attempt,
        meta.author,
      );

      recordCommitLineage(sql, commitId, expectedHead, expectedBase, null);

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
        throw new FusedRaceAbort("branch_moved");
      }

      const epochCheck = sql
        .exec<{ epoch: number }>(
          "SELECT epoch FROM project_epoch WHERE layer_stack_id = ?",
          stackId,
        )
        .toArray();
      if (epochCheck.length !== 1 || epochCheck[0].epoch !== b.epoch) {
        throw new FusedConflictAbort("project_epoch_moved");
      }

      const commitRowJson = {
        commit_id: bytesToHex(commitId),
        layer_stack_id: bytesToHex(stackId),
        root_id: bytesToHex(candidateRoot),
        parent_commit_id: expectedHead ? bytesToHex(expectedHead) : null,
        base_layer_id: bytesToHex(expectedBase),
        second_parent_id: null,
        branch_id: bytesToHex(branchId),
        via: meta.via,
        message: meta.message,
        merged_from_id: meta.mergedFrom ? bytesToHex(meta.mergedFrom) : null,
        created_ms: createdMs,
        logical: meta.logical,
        new_canonical: meta.newCanonical,
        new_stored: meta.newStored,
        new_metadata: meta.newMetadata,
        lww_b64: bytesToB64(meta.lww),
        displaced_id: displaced ? bytesToHex(displaced) : null,
        attempt: bytesToHex(meta.attempt!),
        history_serial: historySerial,
        author: meta.author,
      };

      const lineageRow = sql
        .exec<{ run: ArrayBuffer; depth: number; newest: number; merged: ArrayBuffer | null }>(
          "SELECT run, depth, newest, merged FROM commit_lineage WHERE commit_id = ?",
          commitId,
        )
        .one();

      const change = appendChange(
        sql,
        "commit_fused",
        {
          publication: pubPayload,
          binding_hint_blocks: insertedHints,
          commit: commitRowJson,
          commit_lineage: {
            commit_id: bytesToHex(commitId),
            run: bytesToHex(toBytes(lineageRow.run)),
            depth: lineageRow.depth,
            newest: lineageRow.newest,
            merged: lineageRow.merged ? bytesToHex(toBytes(lineageRow.merged)) : null,
          },
          branch_advance: {
            branch_id: bytesToHex(branchId),
            head_commit_id: bytesToHex(commitId),
          },
        },
        nowMs,
      );

      return {
        status: 200,
        body: {
          outcome: "committed",
          commit_id: bytesToHex(commitId),
          history_serial: historySerial,
          displaced_id: displaced ? bytesToHex(displaced) : null,
          created_ms: createdMs,
          head_seq: change.seq,
          incarnation: innerHist.catalog_incarnation,
          change_entries: [change],
        },
      };
    });

    const updatedMeta = getCfStoreMeta(sql)!;
    return {
      status: result.status,
      body: result.body,
      incarnation: historyMeta.catalog_incarnation,
      headSeq: updatedMeta.head_seq,
    };
  } catch (err) {
    if (err instanceof FusedRaceAbort) {
      const freshMeta = getCfStoreMeta(sql)!;
      return {
        status: 409,
        incarnation: historyMeta.catalog_incarnation,
        headSeq: freshMeta.head_seq,
        body: {
          outcome: "race",
          reason: err.reason,
          lost: err.lost,
          head_seq: freshMeta.head_seq,
          incarnation: historyMeta.catalog_incarnation,
          change_entries: [],
        },
      };
    }
    if (err instanceof FusedConflictAbort) {
      const freshMeta = getCfStoreMeta(sql)!;
      return {
        status: 409,
        incarnation: historyMeta.catalog_incarnation,
        headSeq: freshMeta.head_seq,
        body: {
          outcome: "conflict",
          reason: err.reason,
          head_seq: freshMeta.head_seq,
          incarnation: historyMeta.catalog_incarnation,
          change_entries: [],
        },
      };
    }
    throw err;
  }
}
