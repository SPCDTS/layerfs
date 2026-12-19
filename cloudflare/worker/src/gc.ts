import { logEvent } from "./auth";
import {
  markObjectsBatch,
  packIdKey,
  readRootObjectIdsFromKeptAndLeases,
} from "./gc_mark";
import { closeHistoryClosure } from "./lineage";
import {
  DEFAULT_GC_GRACE_MS,
  DEFAULT_LEASE_TTL_MS,
  getCfStoreMeta,
  getHistoryMeta,
  insertRowsChunked,
  MAX_BOUND_PARAMS,
  requireInitialized,
  selectByKeysChunked,
} from "./schema";
import {
  asRecord,
  bytesToHex,
  hexToBytes,
  optionalInt,
  requireString,
  StoreHttpError,
  toBytes,
  toSqlBlob,
} from "./types";

const TEXT_ENCODER = new TextEncoder();
const MARK_PACK_BATCH = 200;
const ORPHAN_LIST_LIMIT = 250;

export function heartbeatLease(
  sql: SqlStorage,
  rawBody: unknown,
  nowMs: number,
): {
  lease_id: string;
  active: boolean;
  expires_ms: number;
  head_seq: number;
  incarnation: number;
} {
  const body = asRecord(rawBody, "lease/heartbeat");
  const { cfMeta, historyMeta } = requireInitialized(sql);
  const leaseId = requireString(body.lease_id, "lease_id");

  if (body.release === true) {
    sql.exec("DELETE FROM mount_lease WHERE lease_id = ?", leaseId);
    return {
      lease_id: leaseId,
      active: false,
      expires_ms: 0,
      head_seq: cfMeta.head_seq,
      incarnation: historyMeta.catalog_incarnation,
    };
  }

  const machine = requireString(body.machine, "machine");
  const holder = requireString(body.holder, "holder");
  const ttlMs = optionalInt(body.ttl_ms, "ttl_ms") ?? DEFAULT_LEASE_TTL_MS;
  if (ttlMs <= 0 || ttlMs > 86_400_000) {
    throw new StoreHttpError(400, "invalid_input", "ttl_ms out of bounds");
  }
  const pinnedRootsRaw = Array.isArray(body.pinned_roots) ? body.pinned_roots : [];
  const pinnedRoots: string[] = [];
  for (const r of pinnedRootsRaw) {
    if (typeof r !== "string" || !/^[0-9a-fA-F]{64,66}$/.test(r)) {
      throw new StoreHttpError(400, "invalid_input", "pinned_roots must be 32/33-byte hex IDs");
    }
    pinnedRoots.push(r.toLowerCase());
  }

  const expiresMs = nowMs + ttlMs;
  const pinnedBlob = TEXT_ENCODER.encode(JSON.stringify(pinnedRoots));
  sql.exec(
    `INSERT INTO mount_lease (lease_id, machine, holder, expires_ms, pinned_roots)
     VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(lease_id) DO UPDATE SET
       machine = excluded.machine,
       holder = excluded.holder,
       expires_ms = excluded.expires_ms,
       pinned_roots = excluded.pinned_roots`,
    leaseId,
    machine,
    holder,
    expiresMs,
    pinnedBlob,
  );

  return {
    lease_id: leaseId,
    active: true,
    expires_ms: expiresMs,
    head_seq: cfMeta.head_seq,
    incarnation: historyMeta.catalog_incarnation,
  };
}

interface GcMarkCursor {
  phase: "mark_history" | "mark_objects" | "mark_packs" | "sweep_packs" | "sweep_orphans";
  last_pack_id: number;
  r2_cursor: string | null;
  grace_ms: number;
  dead_pack_ids: number[] | null;
}

export async function startGcRun(
  ctx: DurableObjectState,
  rawBody: unknown,
  defaultGraceMs: number,
  nowMs: number,
): Promise<{
  state: string;
  started_ms: number;
  grace_ms: number;
  head_seq: number;
  incarnation: number;
}> {
  const body = rawBody ? asRecord(rawBody, "gc/run") : {};
  const sql = ctx.storage.sql;
  const graceMs = optionalInt(body.grace_ms, "grace_ms") ?? defaultGraceMs;
  if (graceMs < 0) {
    throw new StoreHttpError(400, "invalid_input", "grace_ms must be >= 0");
  }
  let deadPackIds: number[] | null = null;
  if (Array.isArray(body.dead_pack_ids)) {
    deadPackIds = body.dead_pack_ids.map((id) => {
      if (typeof id !== "number" || !Number.isInteger(id) || id <= 0) {
        throw new StoreHttpError(400, "invalid_input", "dead_pack_ids must be positive integers");
      }
      return id;
    });
  }

  const meta = ctx.storage.transactionSync(() => {
    const { cfMeta, historyMeta } = requireInitialized(sql);
    const cursor: GcMarkCursor = {
      phase: "mark_history",
      last_pack_id: 0,
      r2_cursor: null,
      grace_ms: graceMs,
      dead_pack_ids: deadPackIds,
    };
    sql.exec(
      `INSERT INTO gc_run (id, state, mark_cursor, started_ms, updated_ms, swept_packs, orphan_swept, last_error)
       VALUES (1, 'mark_history', ?, ?, ?, 0, 0, NULL)
       ON CONFLICT(id) DO UPDATE SET
         state = 'mark_history',
         mark_cursor = excluded.mark_cursor,
         started_ms = excluded.started_ms,
         updated_ms = excluded.updated_ms,
         swept_packs = 0,
         orphan_swept = 0,
         last_error = NULL`,
      JSON.stringify(cursor),
      nowMs,
      nowMs,
    );
    return {
      head_seq: cfMeta.head_seq,
      incarnation: historyMeta.catalog_incarnation,
    };
  });

  await ctx.storage.setAlarm(Date.now() + 10);
  return {
    state: "mark_history",
    started_ms: nowMs,
    grace_ms: graceMs,
    head_seq: meta.head_seq,
    incarnation: meta.incarnation,
  };
}

export function getGcStatus(sql: SqlStorage): Record<string, unknown> {
  const { cfMeta, historyMeta } = requireInitialized(sql);
  const runRows = sql
    .exec<{
      state: string;
      mark_cursor: string | null;
      started_ms: number | null;
      updated_ms: number | null;
      swept_packs: number;
      orphan_swept: number;
      last_error: string | null;
    }>(
      "SELECT state, mark_cursor, started_ms, updated_ms, swept_packs, orphan_swept, last_error FROM gc_run WHERE id = 1",
    )
    .toArray();
  const pendingCount = sql
    .exec<{ cnt: number }>(
      "SELECT COUNT(*) AS cnt FROM pack_gc WHERE deleted_at_ms IS NULL",
    )
    .one().cnt;
  const deletedCount = sql
    .exec<{ cnt: number }>(
      "SELECT COUNT(*) AS cnt FROM pack_gc WHERE deleted_at_ms IS NOT NULL",
    )
    .one().cnt;
  const activeLeases = sql
    .exec<{ cnt: number }>(
      "SELECT COUNT(*) AS cnt FROM mount_lease WHERE expires_ms > ?",
      Date.now(),
    )
    .one().cnt;

  const run = runRows.length > 0 ? runRows[0] : null;
  return {
    state: run?.state ?? "idle",
    started_ms: run?.started_ms ?? null,
    updated_ms: run?.updated_ms ?? null,
    swept_packs: run?.swept_packs ?? 0,
    orphan_swept: run?.orphan_swept ?? 0,
    last_error: run?.last_error ?? null,
    pending_pack_gc: pendingCount,
    deleted_pack_gc: deletedCount,
    active_leases: activeLeases,
    head_seq: cfMeta.head_seq,
    incarnation: historyMeta.catalog_incarnation,
  };
}

export async function runGcAlarmStep(
  ctx: DurableObjectState,
  bucket: R2Bucket,
  defaultGraceMs: number,
  nowMs: number,
): Promise<void> {
  const sql = ctx.storage.sql;
  const cfMeta = getCfStoreMeta(sql);
  if (!cfMeta || !getHistoryMeta(sql)) {
    return;
  }

  const runRow = sql
    .exec<{ state: string; mark_cursor: string | null }>(
      "SELECT state, mark_cursor FROM gc_run WHERE id = 1",
    )
    .toArray();
  if (runRow.length === 0 || runRow[0].state === "idle") {
    return;
  }

  const cursor: GcMarkCursor = runRow[0].mark_cursor
    ? (JSON.parse(runRow[0].mark_cursor) as GcMarkCursor)
    : {
        phase: "mark_history",
        last_pack_id: 0,
        r2_cursor: null,
        grace_ms: defaultGraceMs,
        dead_pack_ids: null,
      };

  try {
    if (cursor.phase === "mark_history") {
      ctx.storage.transactionSync(() => {
        sql.exec("DELETE FROM mount_lease WHERE expires_ms <= ?", nowMs);
        sql.exec("DELETE FROM gc_dead WHERE kind = 'live_pack'");
        sql.exec("DELETE FROM gc_mark_queue");
        let nextPhase: GcMarkCursor["phase"] = "mark_packs";
        if (cursor.dead_pack_ids === null) {
          closeHistoryClosure(sql);
          const rootIds = readRootObjectIdsFromKeptAndLeases(sql, nowMs);
          if (rootIds.length > 0) {
            insertRowsChunked(
              sql,
              "INSERT INTO gc_mark_queue (object_id, state)",
              2,
              rootIds,
              (id) => [toSqlBlob(id), 0],
              "ON CONFLICT(object_id) DO NOTHING",
            );
            nextPhase = "mark_objects";
          }
        }
        const nextCursor: GcMarkCursor = { ...cursor, phase: nextPhase, last_pack_id: 0 };
        sql.exec(
          "UPDATE gc_run SET state = ?, mark_cursor = ?, updated_ms = ? WHERE id = 1",
          nextPhase,
          JSON.stringify(nextCursor),
          nowMs,
        );
      });
      await ctx.storage.setAlarm(Date.now() + 10);
      return;
    }

    if (cursor.phase === "mark_objects") {
      const more = await markObjectsBatch(ctx, bucket, cfMeta.r2_prefix);
      ctx.storage.transactionSync(() => {
        if (more) {
          sql.exec("UPDATE gc_run SET updated_ms = ? WHERE id = 1", nowMs);
        } else {
          sql.exec("DELETE FROM gc_mark_queue");
          const nextCursor: GcMarkCursor = { ...cursor, phase: "mark_packs", last_pack_id: 0 };
          sql.exec(
            "UPDATE gc_run SET state = 'mark_packs', mark_cursor = ?, updated_ms = ? WHERE id = 1",
            JSON.stringify(nextCursor),
            nowMs,
          );
        }
      });
      await ctx.storage.setAlarm(Date.now() + 10);
      return;
    }

    if (cursor.phase === "mark_packs") {
      const more = ctx.storage.transactionSync(() => {
        if (cursor.dead_pack_ids !== null) {
          const uniqueDeadIds = Array.from(new Set(cursor.dead_pack_ids));
          if (uniqueDeadIds.length > 0) {
            const pRows = selectByKeysChunked<number, { pack_id: number; digest: ArrayBuffer }>(
              sql,
              (placeholders) => `SELECT pack_id, digest FROM pack WHERE pack_id IN (${placeholders})`,
              uniqueDeadIds,
            );
            const graceUntil = nowMs + cursor.grace_ms;
            insertRowsChunked(
              sql,
              "INSERT INTO pack_gc (pack_id, digest, deleted_at_ms, grace_until_ms)",
              4,
              pRows,
              (r) => [r.pack_id, toSqlBlob(toBytes(r.digest)), null, graceUntil],
              "ON CONFLICT(pack_id) DO NOTHING",
            );
          }
          const nextCursor: GcMarkCursor = { ...cursor, phase: "sweep_packs" };
          sql.exec(
            "UPDATE gc_run SET state = 'sweep_packs', mark_cursor = ?, updated_ms = ? WHERE id = 1",
            JSON.stringify(nextCursor),
            nowMs,
          );
          return true;
        }

        const packs = sql
          .exec<{ pack_id: number; digest: ArrayBuffer }>(
            "SELECT pack_id, digest FROM pack WHERE pack_id > ? ORDER BY pack_id ASC LIMIT ?",
            cursor.last_pack_id,
            MARK_PACK_BATCH,
          )
          .toArray();

        let lastId = cursor.last_pack_id;
        if (packs.length > 0) {
          lastId = packs[packs.length - 1].pack_id;
          const liveRows = selectByKeysChunked<ArrayBuffer, { id: ArrayBuffer }>(
            sql,
            (placeholders) =>
              `SELECT id FROM gc_dead WHERE kind = 'live_pack' AND id IN (${placeholders})`,
            packs.map((p) => toSqlBlob(packIdKey(p.pack_id))),
          );
          const liveKeySet = new Set(liveRows.map((r) => bytesToHex(toBytes(r.id))));
          const deadPacks: Array<{ pack_id: number; digest: ArrayBuffer }> = [];
          const livePackIds: number[] = [];
          for (const p of packs) {
            if (liveKeySet.has(bytesToHex(packIdKey(p.pack_id)))) {
              livePackIds.push(p.pack_id);
            } else {
              deadPacks.push(p);
            }
          }
          const graceUntil = nowMs + cursor.grace_ms;
          insertRowsChunked(
            sql,
            "INSERT INTO pack_gc (pack_id, digest, deleted_at_ms, grace_until_ms)",
            4,
            deadPacks,
            (p) => [p.pack_id, toSqlBlob(toBytes(p.digest)), null, graceUntil],
            "ON CONFLICT(pack_id) DO NOTHING",
          );
          for (let start = 0; start < livePackIds.length; start += MAX_BOUND_PARAMS) {
            const slice = livePackIds.slice(start, start + MAX_BOUND_PARAMS);
            const placeholders = slice.map(() => "?").join(",");
            sql.exec(
              `DELETE FROM pack_gc WHERE deleted_at_ms IS NULL AND pack_id IN (${placeholders})`,
              ...slice,
            );
          }
        }

        if (packs.length === MARK_PACK_BATCH) {
          const nextCursor: GcMarkCursor = { ...cursor, last_pack_id: lastId };
          sql.exec(
            "UPDATE gc_run SET mark_cursor = ?, updated_ms = ? WHERE id = 1",
            JSON.stringify(nextCursor),
            nowMs,
          );
          return true;
        }

        const nextCursor: GcMarkCursor = { ...cursor, phase: "sweep_packs", last_pack_id: 0 };
        sql.exec(
          "UPDATE gc_run SET state = 'sweep_packs', mark_cursor = ?, updated_ms = ? WHERE id = 1",
          JSON.stringify(nextCursor),
          nowMs,
        );
        return true;
      });
      if (more) {
        await ctx.storage.setAlarm(Date.now() + 10);
      }
      return;
    }

    if (cursor.phase === "sweep_packs") {
      const leaseMaxRow = sql
        .exec<{ max_exp: number | null }>(
          "SELECT MAX(expires_ms) AS max_exp FROM mount_lease WHERE expires_ms > ?",
          nowMs,
        )
        .one();
      const maxLeaseExp = leaseMaxRow.max_exp ?? 0;

      if (nowMs < maxLeaseExp) {
        const nextCursor: GcMarkCursor = {
          ...cursor,
          phase: "sweep_orphans",
          last_pack_id: 0,
          r2_cursor: null,
        };
        sql.exec(
          "UPDATE gc_run SET state = 'sweep_orphans', mark_cursor = ?, updated_ms = ? WHERE id = 1",
          JSON.stringify(nextCursor),
          nowMs,
        );
        await ctx.storage.setAlarm(Date.now() + 10);
        return;
      }

      const candidates = sql
        .exec<{ pack_id: number; digest: ArrayBuffer; grace_until_ms: number | null }>(
          `SELECT pack_id, digest, grace_until_ms
           FROM pack_gc
           WHERE deleted_at_ms IS NULL
             AND pack_id > ?
             AND (grace_until_ms IS NULL OR grace_until_ms <= ?)
           ORDER BY pack_id ASC
           LIMIT ?`,
          cursor.last_pack_id,
          nowMs,
          MARK_PACK_BATCH,
        )
        .toArray();

      let sweptNow = 0;
      let lastId = cursor.last_pack_id;
      if (candidates.length > 0) {
        lastId = candidates[candidates.length - 1].pack_id;
        const sweepingPackIds = new Set(candidates.map((c) => c.pack_id));
        const uniqueDigests = new Map<string, ArrayBuffer>();
        for (const c of candidates) {
          const digestBytes = toBytes(c.digest);
          const digestHex = bytesToHex(digestBytes);
          if (!uniqueDigests.has(digestHex)) {
            uniqueDigests.set(digestHex, toSqlBlob(digestBytes));
          }
        }

        const activeRows = selectByKeysChunked<
          ArrayBuffer,
          { digest: ArrayBuffer; pack_id: number }
        >(
          sql,
          (placeholders) =>
            `SELECT p.digest, p.pack_id FROM pack p
             WHERE p.digest IN (${placeholders})
               AND NOT EXISTS (
                 SELECT 1 FROM pack_gc g WHERE g.pack_id = p.pack_id AND g.deleted_at_ms IS NOT NULL
               )`,
          Array.from(uniqueDigests.values()),
        );
        const retainedDigests = new Set<string>();
        for (const r of activeRows) {
          if (!sweepingPackIds.has(r.pack_id)) {
            retainedDigests.add(bytesToHex(toBytes(r.digest)));
          }
        }

        const keysToDelete: string[] = [];
        for (const digestHex of uniqueDigests.keys()) {
          if (!retainedDigests.has(digestHex)) {
            keysToDelete.push(`${cfMeta.r2_prefix}packs/${digestHex}`);
          }
        }
        if (keysToDelete.length > 0) {
          await bucket.delete(keysToDelete);
        }

        sweptNow = candidates.length;
        ctx.storage.transactionSync(() => {
          const chunkLimit = MAX_BOUND_PARAMS - 1;
          for (let start = 0; start < candidates.length; start += chunkLimit) {
            const slice = candidates.slice(start, start + chunkLimit);
            const placeholders = slice.map(() => "?").join(",");
            sql.exec(
              `UPDATE pack_gc SET deleted_at_ms = ? WHERE pack_id IN (${placeholders})`,
              nowMs,
              ...slice.map((c) => c.pack_id),
            );
          }
          if (candidates.length === MARK_PACK_BATCH) {
            const nextCursor: GcMarkCursor = { ...cursor, last_pack_id: lastId };
            sql.exec(
              "UPDATE gc_run SET mark_cursor = ?, swept_packs = swept_packs + ?, updated_ms = ? WHERE id = 1",
              JSON.stringify(nextCursor),
              sweptNow,
              nowMs,
            );
          } else {
            const nextCursor: GcMarkCursor = {
              ...cursor,
              phase: "sweep_orphans",
              last_pack_id: 0,
              r2_cursor: null,
            };
            sql.exec(
              "UPDATE gc_run SET state = 'sweep_orphans', mark_cursor = ?, swept_packs = swept_packs + ?, updated_ms = ? WHERE id = 1",
              JSON.stringify(nextCursor),
              sweptNow,
              nowMs,
            );
          }
        });
      } else {
        const nextCursor: GcMarkCursor = {
          ...cursor,
          phase: "sweep_orphans",
          last_pack_id: 0,
          r2_cursor: null,
        };
        sql.exec(
          "UPDATE gc_run SET state = 'sweep_orphans', mark_cursor = ?, updated_ms = ? WHERE id = 1",
          JSON.stringify(nextCursor),
          nowMs,
        );
      }
      await ctx.storage.setAlarm(Date.now() + 10);
      return;
    }

    if (cursor.phase === "sweep_orphans") {
      const prefix = `${cfMeta.r2_prefix}packs/`;
      const listed = await bucket.list({
        prefix,
        limit: ORPHAN_LIST_LIMIT,
        cursor: cursor.r2_cursor ?? undefined,
      });

      const orphanCutoff = nowMs - cursor.grace_ms;
      const eligible: Array<{ key: string; digestHex: string }> = [];
      const uniqueDigests = new Map<string, ArrayBuffer>();

      for (const obj of listed.objects) {
        if (!obj.key.startsWith(prefix)) {
          continue;
        }
        const suffix = obj.key.slice(prefix.length);
        if (!/^[0-9a-f]{64}$/.test(suffix)) {
          continue;
        }
        // Strictly require object.uploaded.getTime() < nowMs - gc_grace_ms!
        if (obj.uploaded.getTime() >= orphanCutoff) {
          continue;
        }
        eligible.push({ key: obj.key, digestHex: suffix });
        if (!uniqueDigests.has(suffix)) {
          uniqueDigests.set(suffix, toSqlBlob(hexToBytes(suffix)));
        }
      }

      let orphanSwept = 0;
      if (eligible.length > 0) {
        const activeRows = selectByKeysChunked<ArrayBuffer, { digest: ArrayBuffer }>(
          sql,
          (placeholders) =>
            `SELECT p.digest FROM pack p
             WHERE p.digest IN (${placeholders})
               AND NOT EXISTS (
                 SELECT 1 FROM pack_gc g WHERE g.pack_id = p.pack_id AND g.deleted_at_ms IS NOT NULL
               )`,
          Array.from(uniqueDigests.values()),
        );
        const activeDigests = new Set(activeRows.map((r) => bytesToHex(toBytes(r.digest))));
        const keysToDelete: string[] = [];
        for (const item of eligible) {
          if (!activeDigests.has(item.digestHex)) {
            keysToDelete.push(item.key);
          }
        }
        if (keysToDelete.length > 0) {
          await bucket.delete(keysToDelete);
          orphanSwept = keysToDelete.length;
        }
      }

      if (listed.truncated && listed.cursor) {
        const nextCursor: GcMarkCursor = { ...cursor, r2_cursor: listed.cursor };
        sql.exec(
          "UPDATE gc_run SET mark_cursor = ?, orphan_swept = orphan_swept + ?, updated_ms = ? WHERE id = 1",
          JSON.stringify(nextCursor),
          orphanSwept,
          nowMs,
        );
        await ctx.storage.setAlarm(Date.now() + 10);
      } else {
        sql.exec(
          "UPDATE gc_run SET state = 'idle', mark_cursor = NULL, orphan_swept = orphan_swept + ?, updated_ms = ? WHERE id = 1",
          orphanSwept,
          nowMs,
        );
        sql.exec("DELETE FROM gc_dead WHERE kind = 'live_pack'");
      }
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : "unknown gc error";
    logEvent("error", "gc_alarm_failed", { error: message });
    sql.exec(
      "UPDATE gc_run SET state = 'idle', last_error = ?, updated_ms = ? WHERE id = 1",
      message,
      nowMs,
    );
  }
}

export { DEFAULT_GC_GRACE_MS };
