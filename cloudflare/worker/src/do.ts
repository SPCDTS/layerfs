import { DurableObject } from "cloudflare:workers";
import { logEvent } from "./auth";
import {
  appendChange,
  DEFAULT_INLINE_SYNC_LIMIT,
  MAX_INLINE_SYNC_BYTES,
  readSyncPageRaw,
  readSyncPageWithMeta,
} from "./changelog";
import {
  getCommitByAttempt,
  holdLane,
  passLane,
  publishBatch,
  runFusedCommit,
} from "./commit";
import {
  handleFusedInlineCommit,
  INLINE_PACK_MAX_BYTES,
  MAX_INLINE_FRAME_BYTES,
} from "./commit_inline";
import {
  applyReserveInTx,
  parseReserveRequest,
} from "./lane";
import {
  DEFAULT_GC_GRACE_MS,
  getGcStatus,
  heartbeatLease,
  runGcAlarmStep,
  startGcRun,
} from "./gc";
import { deriveCatalogId } from "./hash";
import { executeHistoryOp } from "./history";
import {
  ensureSchema,
  getCfStoreMeta,
  getHistoryMeta,
  getStorePolicy,
  normalizeR2Prefix,
  requireInitialized,
  SCHEMA_VERSION,
  SERVER_VERSION,
} from "./schema";
import {
  AUTO_SNAPSHOT_COMPACT_WINDOW,
  createSnapshot,
  fetchSnapshotStream,
  MAX_SYNC_CAPTURE_BYTES,
} from "./snapshot";

export const DEFAULT_AUTO_SNAPSHOT_INTERVAL = 256;
export const AUTO_SNAPSHOT_DELAY_MS = 5_000;

async function scheduleAlarmEarliest(
  ctx: DurableObjectState,
  targetMs: number,
): Promise<void> {
  const existing = await ctx.storage.getAlarm();
  if (existing !== null && existing <= targetMs) {
    return;
  }
  await ctx.storage.setAlarm(targetMs);
}
import {
  asRecord,
  bytesEqual,
  bytesToHex,
  ChangeEntry,
  hexToBytes,
  optionalHexBytes,
  optionalInt,
  StoreHttpError,
  WorkerEnv,
} from "./types";

function jsonResponse(
  status: number,
  body: Record<string, unknown>,
  headSeq: number,
  incarnation: number,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      "X-Layerfs-Seq": String(headSeq),
      "X-Layerfs-Incarnation": String(incarnation),
    },
  });
}

async function readJsonBody(request: Request): Promise<unknown> {
  const text = await request.text();
  if (!text.trim()) {
    return {};
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new StoreHttpError(400, "invalid_json", "request body must be valid JSON");
  }
}

export class LayerfsStoreDO extends DurableObject<WorkerEnv> {
  private snapshotMutationGate: Promise<void> | null = null;
  private snapshotInFlight: Promise<void> | null = null;

  constructor(ctx: DurableObjectState, env: WorkerEnv) {
    super(ctx, env);
    ctx.blockConcurrencyWhile(async () => {
      ensureSchema(this.ctx.storage.sql);
    });
  }

  private async waitForSnapshotGate(): Promise<void> {
    while (this.snapshotMutationGate) {
      await this.snapshotMutationGate;
    }
  }

  private autoSnapshotInterval(): number {
    const raw = this.env.LAYERFS_AUTO_SNAPSHOT_INTERVAL;
    if (raw === undefined || raw.trim().length === 0) {
      return DEFAULT_AUTO_SNAPSHOT_INTERVAL;
    }
    const parsed = Number.parseInt(raw.trim(), 10);
    if (!Number.isFinite(parsed) || parsed < 0) {
      return DEFAULT_AUTO_SNAPSHOT_INTERVAL;
    }
    return parsed;
  }

  private shouldAutoSnapshot(interval: number): boolean {
    if (interval <= 0) {
      return false;
    }
    const rows = this.ctx.storage.sql
      .exec<{ head_seq: number; snapshot_seq: number }>(
        "SELECT head_seq, snapshot_seq FROM cf_store_meta WHERE id = 1",
      )
      .toArray();
    return rows.length > 0 && rows[0].head_seq - rows[0].snapshot_seq >= interval;
  }

  private hasActiveGcRun(): boolean {
    const rows = this.ctx.storage.sql
      .exec<{ state: string }>("SELECT state FROM gc_run WHERE id = 1")
      .toArray();
    return rows.length > 0 && rows[0].state !== "idle";
  }

  private async maybeScheduleAutoSnapshot(): Promise<void> {
    const interval = this.autoSnapshotInterval();
    if (!this.shouldAutoSnapshot(interval)) {
      return;
    }
    await scheduleAlarmEarliest(this.ctx, Date.now() + AUTO_SNAPSHOT_DELAY_MS);
  }

  private async runSnapshotWithGate(
    compact: boolean,
    compactWindow = 0,
  ): Promise<Awaited<ReturnType<typeof createSnapshot>>> {
    await this.waitForSnapshotGate();
    while (this.snapshotInFlight) {
      await this.snapshotInFlight;
    }
    let unlockGate!: () => void;
    const gatePromise = new Promise<void>((resolve) => {
      unlockGate = resolve;
    });
    this.snapshotMutationGate = gatePromise;
    let released = false;
    const releaseGate = (): void => {
      if (!released) {
        released = true;
        if (this.snapshotMutationGate === gatePromise) {
          this.snapshotMutationGate = null;
        }
        unlockGate();
      }
    };
    const snapPromise = createSnapshot(
      this.ctx,
      this.env.PACKS_BUCKET,
      compact,
      releaseGate,
      MAX_SYNC_CAPTURE_BYTES,
      compactWindow,
    );
    this.snapshotInFlight = snapPromise.then(
      () => undefined,
      () => undefined,
    );
    try {
      return await snapPromise;
    } finally {
      releaseGate();
      this.snapshotInFlight = null;
    }
  }

  private currentHeaders(): { headSeq: number; incarnation: number } {
    const row = this.ctx.storage.sql
      .exec<{ head_seq: number | null; incarnation: number | null }>(
        `SELECT
           (SELECT head_seq FROM cf_store_meta WHERE id = 1) AS head_seq,
           (SELECT catalog_incarnation FROM history_meta WHERE id = 1) AS incarnation`,
      )
      .one();
    return {
      headSeq: row.head_seq ?? 0,
      incarnation: row.incarnation ?? 0,
    };
  }

  private handleInit(rawBody: unknown): Response {
    const body = asRecord(rawBody, "init");
    const sql = this.ctx.storage.sql;

    const bindingKeyHex =
      typeof body.binding_key === "string" ? body.binding_key : null;
    if (!bindingKeyHex) {
      throw new StoreHttpError(400, "invalid_input", "binding_key hex is required");
    }
    const bindingKey = hexToBytes(bindingKeyHex);
    if (bindingKey.length < 1 || bindingKey.length > 128) {
      throw new StoreHttpError(400, "invalid_input", "binding_key must be 1..128 bytes");
    }

    const derivedCatalogId = deriveCatalogId(bindingKey);
    const suppliedCatalogId = optionalHexBytes(body.catalog_id, 32, "catalog_id");
    if (
      suppliedCatalogId &&
      !bytesEqual(suppliedCatalogId, derivedCatalogId)
    ) {
      throw new StoreHttpError(400, "integrity", "catalog_id does not match binding_key");
    }

    const r2Prefix = normalizeR2Prefix(
      typeof body.r2_prefix === "string" ? body.r2_prefix : "",
    );
    const incarnation = optionalInt(body.catalog_incarnation, "catalog_incarnation") ?? 1;
    if (incarnation < 1) {
      throw new StoreHttpError(400, "invalid_input", "catalog_incarnation must be >= 1");
    }
    const schemaVersion = optionalInt(body.schema_version, "schema_version") ?? SCHEMA_VERSION;
    if (schemaVersion !== SCHEMA_VERSION) {
      throw new StoreHttpError(400, "invalid_input", "unsupported schema_version");
    }

    const policyRaw = body.store_policy ? asRecord(body.store_policy, "store_policy") : {};
    const formatProfile = optionalInt(policyRaw.format_profile, "format_profile") ?? 1;
    const smallFileThreshold =
      optionalInt(policyRaw.small_file_threshold_bytes, "small_file_threshold_bytes") ?? 131_072;
    const wholeDepth =
      optionalInt(policyRaw.whole_file_delta_max_depth, "whole_file_delta_max_depth") ?? 16;
    const chunkDepth =
      optionalInt(policyRaw.chunk_delta_max_depth, "chunk_delta_max_depth") ?? 16;
    const metadataDepth =
      optionalInt(policyRaw.metadata_delta_max_depth, "metadata_delta_max_depth") ?? 8;

    if (
      formatProfile !== 1 ||
      smallFileThreshold < 131_072 ||
      smallFileThreshold > 1_048_576 ||
      wholeDepth < 0 ||
      wholeDepth > 50 ||
      chunkDepth < 0 ||
      chunkDepth > 50 ||
      metadataDepth < 0 ||
      metadataDepth > 50
    ) {
      throw new StoreHttpError(400, "invalid_input", "store_policy values out of bounds");
    }

    const traceSalt =
      optionalHexBytes(policyRaw.trace_salt, 32, "store_policy.trace_salt") ??
      new Uint8Array(32);
    const schemaSource =
      typeof body.schema_source === "string" ? body.schema_source : "cloudflare";
    const schemaDefinition =
      typeof body.schema_definition === "string" ? body.schema_definition : SERVER_VERSION;

    const out = this.ctx.storage.transactionSync(() => {
      if (getCfStoreMeta(sql) || getHistoryMeta(sql) || getStorePolicy(sql)) {
        throw new StoreHttpError(409, "exists", "store is already initialized");
      }
      sql.exec("INSERT OR IGNORE INTO store_totals(id) VALUES(1)");
      sql.exec(
        "INSERT INTO cf_store_meta (id, schema_version, r2_prefix, head_seq, snapshot_seq, snapshot_key, compacted_seq) VALUES (1, ?, ?, 0, 0, NULL, 0)",
        SCHEMA_VERSION,
        r2Prefix,
      );
      sql.exec(
        `INSERT INTO store_policy (
          id, schema_version, format_profile, small_file_threshold_bytes,
          whole_file_delta_max_depth, chunk_delta_max_depth, metadata_delta_max_depth,
          next_pack_id, next_ordinal, trace_salt
        ) VALUES (1, 1, ?, ?, ?, ?, ?, 1, 1, ?)`,
        formatProfile,
        smallFileThreshold,
        wholeDepth,
        chunkDepth,
        metadataDepth,
        traceSalt,
      );
      sql.exec(
        `INSERT INTO history_meta (
          id, catalog_id, catalog_incarnation, binding_key, identity_format,
          schema_version, next_history_serial, schema_source, schema_definition
        ) VALUES (1, ?, ?, ?, 3, 1, 1, ?, ?)`,
        derivedCatalogId,
        incarnation,
        bindingKey,
        schemaSource,
        schemaDefinition,
      );
      const cf = getCfStoreMeta(sql)!;
      return {
        headSeq: cf.head_seq,
      };
    });

    return jsonResponse(
      200,
      {
        ok: true,
        catalog_id: bytesToHex(derivedCatalogId),
        incarnation,
        r2_prefix: r2Prefix,
        head_seq: out.headSeq,
        store_policy: {
          schema_version: 1,
          format_profile: formatProfile,
          small_file_threshold_bytes: smallFileThreshold,
          whole_file_delta_max_depth: wholeDepth,
          chunk_delta_max_depth: chunkDepth,
          metadata_delta_max_depth: metadataDepth,
          next_pack_id: 1,
          next_ordinal: 1,
          trace_salt: bytesToHex(traceSalt),
        },
        history_meta: {
          catalog_id: bytesToHex(derivedCatalogId),
          catalog_incarnation: incarnation,
          binding_key: bytesToHex(bindingKey),
          identity_format: 3,
          schema_version: 1,
          next_history_serial: 1,
        },
      },
      out.headSeq,
      incarnation,
    );
  }

  private handleOpen(rawBody: unknown, nowMs: number): Response {
    const body = asRecord(rawBody, "open");
    const sql = this.ctx.storage.sql;
    const initPair = requireInitialized(sql);
    let cfMeta = initPair.cfMeta;
    const historyMeta = initPair.historyMeta;
    let policy = initPair.policy;

    const discover = body.discover === true;
    const bindingKeyHex = bytesToHex(historyMeta.binding_key);
    if (body.binding_key !== undefined && body.binding_key !== null) {
      if (typeof body.binding_key !== "string") {
        throw new StoreHttpError(400, "invalid_input", "binding_key must be hex string");
      }
      const bindingKey = hexToBytes(body.binding_key);
      if (!bytesEqual(bindingKey, historyMeta.binding_key)) {
        throw new StoreHttpError(403, "integrity", "binding_key mismatch");
      }
    } else if (!discover) {
      throw new StoreHttpError(
        400,
        "invalid_input",
        "binding_key hex is required unless discover is true",
      );
    }

    const schemaVersion = optionalInt(body.schema_version, "schema_version");
    if (schemaVersion !== null && schemaVersion !== cfMeta.schema_version) {
      throw new StoreHttpError(409, "integrity", "schema_version mismatch");
    }

    const reqInc = optionalInt(body.catalog_incarnation, "catalog_incarnation");
    if (reqInc !== null && reqInc !== historyMeta.catalog_incarnation) {
      throw new StoreHttpError(409, "integrity", "catalog_incarnation mismatch");
    }

    if (typeof body.r2_prefix === "string") {
      const expectedPrefix = normalizeR2Prefix(body.r2_prefix);
      if (expectedPrefix !== cfMeta.r2_prefix) {
        throw new StoreHttpError(409, "integrity", "r2_prefix mismatch");
      }
    }

    const sinceSeq = optionalInt(body.since_seq, "since_seq");
    if (sinceSeq !== null && sinceSeq < 0) {
      throw new StoreHttpError(400, "invalid_input", "since_seq must be a non-negative integer");
    }
    const syncLimit = optionalInt(body.sync_limit, "sync_limit") ?? DEFAULT_INLINE_SYNC_LIMIT;
    if (syncLimit < 1) {
      throw new StoreHttpError(400, "invalid_input", "sync_limit must be >= 1");
    }
    const reserveReq = parseReserveRequest(body.reserve);
    const hasLease = body.lease !== undefined && body.lease !== null;
    if (discover && (reserveReq !== null || hasLease)) {
      throw new StoreHttpError(
        400,
        "invalid_input",
        "reserve and lease are not allowed when discover is true",
      );
    }

    let openReserved: Record<string, unknown> | null = null;
    let openChangeEntries: ChangeEntry[] = [];
    let openLease: { lease_id: string; active: boolean; expires_ms: number } | null = null;

    if (reserveReq !== null || hasLease) {
      this.ctx.storage.transactionSync(() => {
        const fresh = requireInitialized(sql);
        cfMeta = fresh.cfMeta;
        policy = fresh.policy;
        if (reserveReq !== null) {
          const appliedRes = applyReserveInTx(
            sql,
            policy,
            reserveReq,
            nowMs,
            cfMeta.head_seq,
          );
          openReserved = { ...appliedRes.reserved };
          if (appliedRes.entry !== null) {
            openChangeEntries = [appliedRes.entry];
          }
          cfMeta = getCfStoreMeta(sql)!;
          policy = getStorePolicy(sql)!;
        }
        if (hasLease) {
          const leaseRes = heartbeatLease(sql, body.lease, nowMs);
          openLease = {
            lease_id: leaseRes.lease_id,
            active: leaseRes.active,
            expires_ms: leaseRes.expires_ms,
          };
        }
      });
    }

    const responseBody: Record<string, unknown> = {
      ok: true,
      binding_key: bindingKeyHex,
      catalog_id: bytesToHex(historyMeta.catalog_id),
      incarnation: historyMeta.catalog_incarnation,
      r2_prefix: cfMeta.r2_prefix,
      schema_version: cfMeta.schema_version,
      head_seq: cfMeta.head_seq,
      snapshot_seq: cfMeta.snapshot_seq,
      snapshot_key: cfMeta.snapshot_key,
      compacted_seq: cfMeta.compacted_seq,
      capabilities: {
        commit_fused_inline: true,
        inline_pack_max_bytes: INLINE_PACK_MAX_BYTES,
      },
      history_meta: {
        catalog_id: bytesToHex(historyMeta.catalog_id),
        catalog_incarnation: historyMeta.catalog_incarnation,
        binding_key: bindingKeyHex,
        identity_format: historyMeta.identity_format,
        schema_version: historyMeta.schema_version,
        next_history_serial: historyMeta.next_history_serial,
        schema_source: historyMeta.schema_source,
        schema_definition: historyMeta.schema_definition,
      },
      store_policy: {
        schema_version: policy.schema_version,
        format_profile: policy.format_profile,
        small_file_threshold_bytes: policy.small_file_threshold_bytes,
        whole_file_delta_max_depth: policy.whole_file_delta_max_depth,
        chunk_delta_max_depth: policy.chunk_delta_max_depth,
        metadata_delta_max_depth: policy.metadata_delta_max_depth,
        next_pack_id: policy.next_pack_id,
        next_ordinal: policy.next_ordinal,
        trace_salt: bytesToHex(policy.trace_salt),
      },
    };
    if (openReserved !== null) {
      responseBody.reserved = openReserved;
      responseBody.change_entries = openChangeEntries;
    }
    if (openLease !== null) {
      responseBody.lease = openLease;
    }

    const syncAfter =
      sinceSeq !== null
        ? sinceSeq
        : body.cold_inline_sync === true && cfMeta.head_seq > cfMeta.snapshot_seq
          ? cfMeta.snapshot_seq
          : null;
    if (syncAfter !== null) {
      const syncPage = readSyncPageWithMeta(
        sql,
        cfMeta,
        historyMeta,
        syncAfter,
        syncLimit,
        MAX_INLINE_SYNC_BYTES,
      );
      responseBody.sync = {
        reset_required: syncPage.reset_required,
        min_seq: syncPage.min_seq,
        entries: syncPage.entries,
        has_more: syncPage.has_more,
      };
    }

    return jsonResponse(
      200,
      responseBody,
      cfMeta.head_seq,
      historyMeta.catalog_incarnation,
    );
  }

  private handleReserve(rawBody: unknown, nowMs: number): Response {
    const body = asRecord(rawBody, "reserve");
    const sql = this.ctx.storage.sql;
    const packs = optionalInt(body.packs, "packs") ?? 0;
    const ordinals = optionalInt(body.ordinals, "ordinals") ?? 0;
    if (packs < 0 || ordinals < 0) {
      throw new StoreHttpError(400, "invalid_input", "packs and ordinals must be >= 0");
    }

    const out = this.ctx.storage.transactionSync(() => {
      const { cfMeta, historyMeta, policy } = requireInitialized(sql);
      const reqInc = optionalInt(body.catalog_incarnation, "catalog_incarnation");
      if (reqInc !== null && reqInc !== historyMeta.catalog_incarnation) {
        throw new StoreHttpError(409, "stale_store", "catalog incarnation mismatch");
      }

      const firstPackId = policy.next_pack_id;
      const firstOrdinal = policy.next_ordinal;
      const nextPackId = firstPackId + packs;
      const nextOrdinal = firstOrdinal + ordinals;

      if (!Number.isSafeInteger(nextPackId) || nextOrdinal > 4_294_967_296) {
        throw new StoreHttpError(409, "capacity", "pack or ordinal space exhausted");
      }

      const entries: ChangeEntry[] = [];
      let headSeq = cfMeta.head_seq;
      if (packs > 0 || ordinals > 0) {
        sql.exec(
          "UPDATE store_policy SET next_pack_id = ?, next_ordinal = ? WHERE id = 1",
          nextPackId,
          nextOrdinal,
        );
        const entry = appendChange(
          sql,
          "reserve",
          { next_pack_id: nextPackId, next_ordinal: nextOrdinal },
          nowMs,
        );
        entries.push(entry);
        headSeq = entry.seq;
      }

      return {
        firstPackId,
        firstOrdinal,
        headSeq,
        incarnation: historyMeta.catalog_incarnation,
        entries,
      };
    });

    return jsonResponse(
      200,
      {
        first_pack_id: out.firstPackId,
        first_ordinal: out.firstOrdinal,
        head_seq: out.headSeq,
        incarnation: out.incarnation,
        change_entries: out.entries,
      },
      out.headSeq,
      out.incarnation,
    );
  }

  override async fetch(request: Request): Promise<Response> {
    const startMs = Date.now();
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method.toUpperCase();

    try {
      if (method === "GET" && path === "/v1/health") {
        const { headSeq, incarnation } = this.currentHeaders();
        const doColo = request.cf?.colo ?? null;
        return jsonResponse(
          200,
          {
            ok: true,
            server_version: SERVER_VERSION,
            do_colo: doColo,
            latency_ms: Date.now() - startMs,
          },
          headSeq,
          incarnation,
        );
      }

      if (method === "POST" && path === "/v1/init") {
        const body = await readJsonBody(request);
        await this.waitForSnapshotGate();
        return this.handleInit(body);
      }

      if (method === "POST" && path === "/v1/open") {
        const body = await readJsonBody(request);
        const bodyRec = asRecord(body, "open");
        const wroteOpen =
          bodyRec.discover !== true &&
          ((bodyRec.reserve !== undefined && bodyRec.reserve !== null) ||
            (bodyRec.lease !== undefined && bodyRec.lease !== null));
        if (wroteOpen) {
          await this.waitForSnapshotGate();
        }
        const resp = this.handleOpen(body, startMs);
        if (wroteOpen && resp.ok) {
          await this.maybeScheduleAutoSnapshot();
        }
        return resp;
      }

      if (method === "GET" && path === "/v1/sync") {
        const afterSeqParam = url.searchParams.get("after_seq") ?? "0";
        const limitParam = url.searchParams.get("limit") ?? "256";
        const afterSeq = Number.parseInt(afterSeqParam, 10);
        const limit = Number.parseInt(limitParam, 10);
        if (!Number.isFinite(afterSeq) || !Number.isFinite(limit)) {
          throw new StoreHttpError(400, "invalid_input", "after_seq and limit must be integers");
        }
        const page = readSyncPageRaw(this.ctx.storage.sql, afterSeq, limit);
        return new Response(page.body, {
          status: 200,
          headers: {
            "Content-Type": "application/json",
            "X-Layerfs-Seq": String(page.head_seq),
            "X-Layerfs-Incarnation": String(page.incarnation),
          },
        });
      }

      if (method === "POST" && path === "/v1/snapshot") {
        const body = asRecord(await readJsonBody(request), "snapshot");
        const compact = body.compact === true;
        const snap = await this.runSnapshotWithGate(compact, 0);
        return jsonResponse(200, snap, snap.head_seq, snap.incarnation);
      }

      if (method === "GET" && path === "/v1/snapshot") {
        const seqParamRaw = url.searchParams.get("seq");
        const seqParam =
          seqParamRaw !== null ? Number.parseInt(seqParamRaw, 10) : null;
        if (seqParamRaw !== null && !Number.isFinite(seqParam)) {
          throw new StoreHttpError(400, "invalid_input", "seq must be an integer");
        }
        const formatRaw = url.searchParams.get("format") ?? "ndjson";
        if (formatRaw !== "ndjson" && formatRaw !== "bin") {
          throw new StoreHttpError(400, "invalid_input", "format must be ndjson or bin");
        }
        const res = await fetchSnapshotStream(
          this.ctx.storage.sql,
          this.env.PACKS_BUCKET,
          seqParam,
          request,
          formatRaw,
        );
        const headers: Record<string, string> = {
          "Content-Type": res.contentType,
          "X-Layerfs-Seq": String(res.headSeq),
          "X-Layerfs-Incarnation": String(res.incarnation),
          "X-Layerfs-Snapshot-Seq": String(res.snapshotSeq),
          "X-Layerfs-Snapshot-Compressed-Bytes": String(res.compressedBytes),
        };
        if (res.compressed) {
          headers["Content-Encoding"] = "gzip";
          headers["Content-Length"] = String(res.compressedBytes);
          return new Response(res.stream, {
            status: 200,
            encodeBody: "manual",
            headers,
          } as ResponseInit);
        }
        return new Response(res.stream, {
          status: 200,
          headers,
        });
      }

      if (method === "POST" && path === "/v1/reserve") {
        const body = await readJsonBody(request);
        await this.waitForSnapshotGate();
        const resp = this.handleReserve(body, startMs);
        await this.maybeScheduleAutoSnapshot();
        return resp;
      }

      if (method === "POST" && path === "/v1/lane/hold") {
        const body = await readJsonBody(request);
        await this.waitForSnapshotGate();
        const res = this.ctx.storage.transactionSync(() =>
          holdLane(this.ctx.storage.sql, body, startMs),
        );
        if (res.change_entries.length > 0) {
          await this.maybeScheduleAutoSnapshot();
        }
        return jsonResponse(200, res, res.head_seq, res.incarnation);
      }

      if (method === "POST" && path === "/v1/lane/pass") {
        const body = await readJsonBody(request);
        await this.waitForSnapshotGate();
        const res = this.ctx.storage.transactionSync(() =>
          passLane(this.ctx.storage.sql, body),
        );
        return jsonResponse(200, res, res.head_seq, res.incarnation);
      }

      if (method === "POST" && path === "/v1/publish") {
        const body = await readJsonBody(request);
        await this.waitForSnapshotGate();
        const res = this.ctx.storage.transactionSync(() =>
          publishBatch(this.ctx.storage.sql, body, startMs),
        );
        if (res.change_entries.length > 0) {
          await this.maybeScheduleAutoSnapshot();
        }
        return jsonResponse(200, res, res.head_seq, res.incarnation);
      }

      if (method === "POST" && path === "/v1/commit/fused") {
        const body = await readJsonBody(request);
        await this.waitForSnapshotGate();
        const res = runFusedCommit(this.ctx, body, startMs);
        if (res.status === 200) {
          await this.maybeScheduleAutoSnapshot();
        }
        return jsonResponse(res.status, res.body, res.headSeq, res.incarnation);
      }

      if (method === "POST" && path === "/v1/commit/fused-inline") {
        const lenHeader = request.headers.get("Content-Length");
        if (lenHeader !== null) {
          const parsedLen = Number.parseInt(lenHeader, 10);
          if (Number.isFinite(parsedLen) && parsedLen > MAX_INLINE_FRAME_BYTES) {
            throw new StoreHttpError(
              413,
              "payload_too_large",
              `inline commit frame exceeds ${MAX_INLINE_FRAME_BYTES} bytes`,
            );
          }
        }
        const buf = await request.arrayBuffer();
        if (buf.byteLength > MAX_INLINE_FRAME_BYTES) {
          throw new StoreHttpError(
            413,
            "payload_too_large",
            `inline commit frame exceeds ${MAX_INLINE_FRAME_BYTES} bytes`,
          );
        }
        await this.waitForSnapshotGate();
        const res = await handleFusedInlineCommit(
          this.ctx,
          this.env.PACKS_BUCKET,
          buf,
          startMs,
          () => this.waitForSnapshotGate(),
        );
        if (res.status === 200) {
          await this.maybeScheduleAutoSnapshot();
        }
        return jsonResponse(res.status, res.body, res.headSeq, res.incarnation);
      }

      if (method === "GET" && path === "/v1/commit/by-attempt") {
        const attemptHex = url.searchParams.get("attempt");
        if (!attemptHex) {
          throw new StoreHttpError(400, "invalid_input", "attempt query param is required");
        }
        const res = getCommitByAttempt(this.ctx.storage.sql, attemptHex);
        return jsonResponse(200, res, res.head_seq, res.incarnation);
      }

      if (method === "POST" && path === "/v1/history/op") {
        const body = await readJsonBody(request);
        await this.waitForSnapshotGate();
        const res = executeHistoryOp(this.ctx, body, startMs);
        if (res.change_entries.length > 0) {
          await this.maybeScheduleAutoSnapshot();
        }
        return jsonResponse(200, res, res.head_seq, res.incarnation);
      }

      if (method === "POST" && path === "/v1/lease/heartbeat") {
        const body = await readJsonBody(request);
        await this.waitForSnapshotGate();
        const res = this.ctx.storage.transactionSync(() =>
          heartbeatLease(this.ctx.storage.sql, body, startMs),
        );
        return jsonResponse(200, res, res.head_seq, res.incarnation);
      }

      if (method === "POST" && path === "/v1/gc/run") {
        const body = await readJsonBody(request);
        await this.waitForSnapshotGate();
        const defaultGrace = this.env.LAYERFS_GC_GRACE_MS
          ? Number.parseInt(this.env.LAYERFS_GC_GRACE_MS, 10)
          : DEFAULT_GC_GRACE_MS;
        const res = await startGcRun(this.ctx, body, defaultGrace, startMs);
        return jsonResponse(200, res, res.head_seq, res.incarnation);
      }

      if (method === "GET" && path === "/v1/gc/status") {
        const res = getGcStatus(this.ctx.storage.sql);
        const headSeq = res.head_seq as number;
        const incarnation = res.incarnation as number;
        return jsonResponse(200, res, headSeq, incarnation);
      }

      const { headSeq, incarnation } = this.currentHeaders();
      return jsonResponse(
        404,
        { error: { code: "not_found", message: `unknown route ${method} ${path}` } },
        headSeq,
        incarnation,
      );
    } catch (err) {
      const { headSeq, incarnation } = this.currentHeaders();
      if (err instanceof StoreHttpError) {
        logEvent("warn", "do_request_error", {
          method,
          path,
          status: err.status,
          code: err.code,
          message: err.message,
        });
        return jsonResponse(
          err.status,
          {
            error: {
              code: err.code,
              message: err.message,
              ...(err.details ?? {}),
            },
            ...(err.details ?? {}),
          },
          headSeq,
          incarnation,
        );
      }
      const msg = err instanceof Error ? err.message : "internal error";
      logEvent("error", "do_unhandled_error", { method, path, error: msg });
      return jsonResponse(
        500,
        { error: { code: "internal", message: msg } },
        headSeq,
        incarnation,
      );
    }
  }

  override async alarm(): Promise<void> {
    const defaultGrace = this.env.LAYERFS_GC_GRACE_MS
      ? Number.parseInt(this.env.LAYERFS_GC_GRACE_MS, 10)
      : DEFAULT_GC_GRACE_MS;
    const graceMs = Number.isFinite(defaultGrace) ? defaultGrace : DEFAULT_GC_GRACE_MS;

    if (this.hasActiveGcRun()) {
      await this.waitForSnapshotGate();
      while (this.snapshotInFlight) {
        await this.snapshotInFlight;
      }
      await runGcAlarmStep(this.ctx, this.env.PACKS_BUCKET, graceMs, Date.now());
    }

    const interval = this.autoSnapshotInterval();
    if (
      !this.hasActiveGcRun() &&
      interval > 0 &&
      this.shouldAutoSnapshot(interval) &&
      !this.snapshotInFlight
    ) {
      try {
        await this.runSnapshotWithGate(true, AUTO_SNAPSHOT_COMPACT_WINDOW);
      } catch (err) {
        const msg = err instanceof Error ? err.message : "unknown auto-snapshot error";
        logEvent("error", "auto_snapshot_failed", { error: msg });
      }
    }

    if (this.hasActiveGcRun()) {
      await scheduleAlarmEarliest(this.ctx, Date.now() + 10);
    } else if (interval > 0 && this.shouldAutoSnapshot(interval)) {
      await scheduleAlarmEarliest(this.ctx, Date.now() + AUTO_SNAPSHOT_DELAY_MS);
    }
  }
}
