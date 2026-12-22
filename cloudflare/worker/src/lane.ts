import { appendChange } from "./changelog";
import { DEFAULT_LANE_TTL_MS, requireInitialized } from "./schema";
import {
  asRecord,
  bytesEqual,
  ChangeEntry,
  hexToBytes,
  optionalHexBytes,
  optionalInt,
  requireB64Bytes,
  requireHexBytes,
  StoreHttpError,
  toBytes,
  toOptBytes,
} from "./types";

export function enforcePublishLane(
  sql: SqlStorage,
  laneToken: string | null | undefined,
  nowMs: number,
): void {
  const rows = sql
    .exec<{ owner_token: string; expires_ms: number }>(
      "SELECT owner_token, expires_ms FROM publish_lane_lock WHERE id = 1",
    )
    .toArray();
  if (rows.length === 0) {
    if (laneToken) {
      throw new StoreHttpError(409, "lane_lost", "publication lane is not held");
    }
    return;
  }
  const lock = rows[0];
  if (lock.expires_ms <= nowMs) {
    sql.exec("DELETE FROM publish_lane_lock WHERE id = 1");
    if (laneToken) {
      throw new StoreHttpError(409, "lane_lost", "publication lane expired");
    }
    return;
  }
  if (!laneToken || laneToken !== lock.owner_token) {
    throw new StoreHttpError(409, "busy", "publication lane is held by another owner");
  }
}

export interface ReserveRequest {
  packs: number;
  ordinals: number;
}

export interface ReserveResult {
  first_pack_id: number;
  packs: number;
  first_ordinal: number;
  ordinals: number;
}

export function parseReserveRequest(raw: unknown): ReserveRequest | null {
  if (raw === undefined || raw === null) {
    return null;
  }
  const resObj = asRecord(raw, "reserve");
  const packs = optionalInt(resObj.packs, "reserve.packs") ?? 0;
  const ordinals = optionalInt(resObj.ordinals, "reserve.ordinals") ?? 0;
  if (packs < 0 || ordinals < 0) {
    throw new StoreHttpError(
      400,
      "invalid_input",
      "reserve.packs and reserve.ordinals must be >= 0",
    );
  }
  return { packs, ordinals };
}

export function applyReserveInTx(
  sql: SqlStorage,
  policy: { next_pack_id: number; next_ordinal: number },
  req: ReserveRequest,
  nowMs: number,
  currentHeadSeq: number,
): { reserved: ReserveResult; headSeq: number; entry: ChangeEntry | null } {
  const firstPackId = policy.next_pack_id;
  const firstOrdinal = policy.next_ordinal;
  const nextPackId = firstPackId + req.packs;
  const nextOrdinal = firstOrdinal + req.ordinals;
  if (!Number.isSafeInteger(nextPackId) || nextOrdinal > 4_294_967_296) {
    throw new StoreHttpError(409, "capacity", "pack or ordinal space exhausted");
  }
  if (req.packs === 0 && req.ordinals === 0) {
    return {
      reserved: {
        first_pack_id: firstPackId,
        packs: 0,
        first_ordinal: firstOrdinal,
        ordinals: 0,
      },
      headSeq: currentHeadSeq,
      entry: null,
    };
  }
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
  return {
    reserved: {
      first_pack_id: firstPackId,
      packs: req.packs,
      first_ordinal: firstOrdinal,
      ordinals: req.ordinals,
    },
    headSeq: entry.seq,
    entry,
  };
}

export function holdLane(
  sql: SqlStorage,
  rawBody: unknown,
  nowMs: number,
): {
  owner_token: string;
  expires_ms: number;
  unmoved: boolean;
  reserved?: ReserveResult;
  head_seq: number;
  incarnation: number;
  change_entries: ChangeEntry[];
} {
  const body = asRecord(rawBody, "lane/hold");
  const { cfMeta, historyMeta, policy } = requireInitialized(sql);

  const reqInc = optionalInt(body.catalog_incarnation, "catalog_incarnation");
  if (reqInc !== null && reqInc !== historyMeta.catalog_incarnation) {
    throw new StoreHttpError(409, "stale_store", "catalog incarnation mismatch");
  }

  let holderNonce: Uint8Array;
  if (typeof body.holder_nonce === "string") {
    holderNonce = /^[0-9a-fA-F]+$/.test(body.holder_nonce)
      ? hexToBytes(body.holder_nonce)
      : requireB64Bytes(body.holder_nonce, "holder_nonce");
  } else {
    throw new StoreHttpError(400, "invalid_input", "holder_nonce is required");
  }
  if (holderNonce.length === 0 || holderNonce.length > 64) {
    throw new StoreHttpError(400, "invalid_input", "holder_nonce length out of bounds");
  }

  const ttlMs = optionalInt(body.ttl_ms, "ttl_ms") ?? DEFAULT_LANE_TTL_MS;
  if (ttlMs <= 0 || ttlMs > 3_600_000) {
    throw new StoreHttpError(400, "invalid_input", "ttl_ms out of bounds");
  }

  const reserveReq = parseReserveRequest(body.reserve);
  if (reserveReq !== null) {
    const nextPackId = policy.next_pack_id + reserveReq.packs;
    const nextOrdinal = policy.next_ordinal + reserveReq.ordinals;
    if (!Number.isSafeInteger(nextPackId) || nextOrdinal > 4_294_967_296) {
      throw new StoreHttpError(409, "capacity", "pack or ordinal space exhausted");
    }
  }

  const existing = sql
    .exec<{ owner_token: string; expires_ms: number }>(
      "SELECT owner_token, expires_ms FROM publish_lane_lock WHERE id = 1",
    )
    .toArray();
  if (existing.length > 0 && existing[0].expires_ms > nowMs) {
    throw new StoreHttpError(409, "busy", "publication lane already held", {
      expires_ms: existing[0].expires_ms,
    });
  }

  const ownerToken = crypto.randomUUID();
  const expiresMs = nowMs + ttlMs;
  sql.exec(
    "INSERT OR REPLACE INTO publish_lane_lock (id, owner_token, holder_nonce, expires_ms) VALUES (1, ?, ?, ?)",
    ownerToken,
    holderNonce,
    expiresMs,
  );

  let unmoved = false;
  if (body.probe !== undefined && body.probe !== null) {
    const probe = asRecord(body.probe, "probe");
    const branchId = requireHexBytes(probe.branch_id, 17, "probe.branch_id");
    const expectedBase = requireHexBytes(probe.expected_base, 33, "probe.expected_base");
    const expectedHead = optionalHexBytes(probe.expected_head, 33, "probe.expected_head");
    const branchRows = sql
      .exec<{ base_layer_id: ArrayBuffer; head_commit_id: ArrayBuffer | null }>(
        `SELECT b.base_layer_id, b.head_commit_id
         FROM branch b
         WHERE b.branch_id = ?
           AND NOT EXISTS (SELECT 1 FROM branch_retired r WHERE r.branch_id = b.branch_id)
           AND NOT EXISTS (SELECT 1 FROM layer_stack_retired s WHERE s.layer_stack_id = b.layer_stack_id)`,
        branchId,
      )
      .toArray();
    if (branchRows.length === 1) {
      const b = branchRows[0];
      const baseMatch = bytesEqual(toBytes(b.base_layer_id), expectedBase);
      const actualHead = toOptBytes(b.head_commit_id);
      const headMatch =
        actualHead === null && expectedHead === null
          ? true
          : actualHead !== null &&
            expectedHead !== null &&
            bytesEqual(actualHead, expectedHead);
      unmoved = baseMatch && headMatch;
    }
  }

  let headSeq = cfMeta.head_seq;
  const entries: ChangeEntry[] = [];
  if (reserveReq !== null) {
    const applied = applyReserveInTx(sql, policy, reserveReq, nowMs, headSeq);
    headSeq = applied.headSeq;
    if (applied.entry !== null) {
      entries.push(applied.entry);
    }
    return {
      owner_token: ownerToken,
      expires_ms: expiresMs,
      unmoved,
      reserved: applied.reserved,
      head_seq: headSeq,
      incarnation: historyMeta.catalog_incarnation,
      change_entries: entries,
    };
  }

  return {
    owner_token: ownerToken,
    expires_ms: expiresMs,
    unmoved,
    head_seq: headSeq,
    incarnation: historyMeta.catalog_incarnation,
    change_entries: entries,
  };
}

export function passLane(
  sql: SqlStorage,
  rawBody: unknown,
): {
  ok: boolean;
  released: boolean;
  head_seq: number;
  incarnation: number;
  change_entries: ChangeEntry[];
} {
  const body = asRecord(rawBody, "lane/pass");
  const { cfMeta, historyMeta } = requireInitialized(sql);
  if (typeof body.owner_token !== "string" || body.owner_token.length === 0) {
    throw new StoreHttpError(400, "invalid_input", "owner_token is required");
  }
  const deleted = sql
    .exec<{ owner_token: string }>(
      "DELETE FROM publish_lane_lock WHERE id = 1 AND owner_token = ? RETURNING owner_token",
      body.owner_token,
    )
    .toArray();
  return {
    ok: true,
    released: deleted.length === 1,
    head_seq: cfMeta.head_seq,
    incarnation: historyMeta.catalog_incarnation,
    change_entries: [],
  };
}
