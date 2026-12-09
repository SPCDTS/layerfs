import { DEFAULT_LANE_TTL_MS, requireInitialized } from "./schema";
import {
  asRecord,
  bytesToHex,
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

export function holdLane(
  sql: SqlStorage,
  rawBody: unknown,
  nowMs: number,
): {
  owner_token: string;
  expires_ms: number;
  unmoved: boolean;
  head_seq: number;
  incarnation: number;
  change_entries: ChangeEntry[];
} {
  const body = asRecord(rawBody, "lane/hold");
  const { cfMeta, historyMeta } = requireInitialized(sql);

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
      const baseMatch = bytesToHex(toBytes(b.base_layer_id)) === bytesToHex(expectedBase);
      const actualHead = toOptBytes(b.head_commit_id);
      const headMatch =
        actualHead === null && expectedHead === null
          ? true
          : actualHead !== null &&
            expectedHead !== null &&
            bytesToHex(actualHead) === bytesToHex(expectedHead);
      unmoved = baseMatch && headMatch;
    }
  }

  return {
    owner_token: ownerToken,
    expires_ms: expiresMs,
    unmoved,
    head_seq: cfMeta.head_seq,
    incarnation: historyMeta.catalog_incarnation,
    change_entries: [],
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
