import { runFusedCommit } from "./commit";
import { requireInitialized } from "./schema";
import {
  asRecord,
  hexToBytes,
  optionalInt,
  requireInt,
  StoreHttpError,
  toSqlBlob,
} from "./types";

export const INLINE_PACK_MAX_BYTES = 2 * 1024 * 1024;
export const MAX_INLINE_JSON_BYTES = 4 * 1024 * 1024;
export const MAX_INLINE_PACK_COUNT = 32;
export const MAX_INLINE_FRAME_BYTES =
  4 + MAX_INLINE_JSON_BYTES + INLINE_PACK_MAX_BYTES;

const UTF8_DECODER = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export interface InlinePackSlice {
  digestHex: string;
  digestBytes: Uint8Array;
  slice: Uint8Array;
}

export interface ParsedInlineCommit {
  body: Record<string, unknown>;
  packs: InlinePackSlice[];
}

export function packObjectKey(digestHex: string): string {
  return `packs/${digestHex}`;
}

/**
 * Parses `[4B u32-be json_len][UTF-8 JSON body][pack_0 bytes][pack_1 bytes]...`.
 * Strictly enforces size, pack count, 64-hex digest, and exact trailing byte match.
 */
export function parseInlineCommitFrame(buf: ArrayBuffer): ParsedInlineCommit {
  if (buf.byteLength < 4) {
    throw new StoreHttpError(
      400,
      "invalid_input",
      "inline commit frame truncated before json_len",
    );
  }
  const view = new DataView(buf);
  const jsonLen = view.getUint32(0, false);
  if (jsonLen === 0 || jsonLen > MAX_INLINE_JSON_BYTES) {
    throw new StoreHttpError(
      400,
      "invalid_input",
      `inline commit json_len must be 1..${MAX_INLINE_JSON_BYTES}`,
    );
  }
  if (4 + jsonLen > buf.byteLength) {
    throw new StoreHttpError(
      400,
      "invalid_input",
      "inline commit frame truncated inside JSON body",
    );
  }

  let jsonText: string;
  try {
    jsonText = UTF8_DECODER.decode(new Uint8Array(buf, 4, jsonLen));
  } catch {
    throw new StoreHttpError(
      400,
      "invalid_json",
      "inline commit JSON body must be valid UTF-8",
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(jsonText);
  } catch {
    throw new StoreHttpError(
      400,
      "invalid_json",
      "inline commit JSON body must be valid JSON",
    );
  }
  const body = asRecord(parsed, "commit/fused-inline");

  const rawPacks = body.inline_packs;
  if (rawPacks !== undefined && rawPacks !== null && !Array.isArray(rawPacks)) {
    throw new StoreHttpError(
      400,
      "invalid_input",
      "inline_packs must be an array",
    );
  }
  const packList = Array.isArray(rawPacks) ? rawPacks : [];
  if (packList.length > MAX_INLINE_PACK_COUNT) {
    throw new StoreHttpError(
      400,
      "invalid_input",
      `inline_packs length exceeds ${MAX_INLINE_PACK_COUNT}`,
    );
  }

  let offset = 4 + jsonLen;
  let totalPackBytes = 0;
  const packs: InlinePackSlice[] = [];
  for (let i = 0; i < packList.length; i++) {
    const entry = asRecord(packList[i], `inline_packs[${i}]`);
    const digestRaw = entry.digest;
    if (typeof digestRaw !== "string" || digestRaw.length !== 64) {
      throw new StoreHttpError(
        400,
        "invalid_input",
        `inline_packs[${i}].digest must be a 64-char hex string`,
      );
    }
    const digestBytes = hexToBytes(digestRaw);
    if (digestBytes.length !== 32) {
      throw new StoreHttpError(
        400,
        "invalid_input",
        `inline_packs[${i}].digest must be 32 bytes`,
      );
    }
    const digestHex = digestRaw.toLowerCase();
    const length = requireInt(entry.length, `inline_packs[${i}].length`);
    if (length < 0) {
      throw new StoreHttpError(
        400,
        "invalid_input",
        `inline_packs[${i}].length must be >= 0`,
      );
    }
    totalPackBytes += length;
    if (totalPackBytes > INLINE_PACK_MAX_BYTES) {
      throw new StoreHttpError(
        413,
        "inline_too_large",
        `inline pack bytes exceed ${INLINE_PACK_MAX_BYTES}`,
      );
    }
    if (offset + length > buf.byteLength) {
      throw new StoreHttpError(
        400,
        "invalid_input",
        "inline commit frame truncated inside pack payload",
      );
    }
    packs.push({
      digestHex,
      digestBytes,
      slice: new Uint8Array(buf, offset, length),
    });
    offset += length;
  }

  if (offset !== buf.byteLength) {
    throw new StoreHttpError(
      400,
      "invalid_input",
      "inline commit frame has unexpected trailing bytes",
    );
  }

  if (packs.length > 0) {
    const referencedDigests = new Set<string>();
    if (body.tail && typeof body.tail === "object" && !Array.isArray(body.tail)) {
      const tailPacks = (body.tail as Record<string, unknown>).packs;
      if (Array.isArray(tailPacks)) {
        for (const tp of tailPacks) {
          if (tp && typeof tp === "object" && !Array.isArray(tp)) {
            const d = (tp as Record<string, unknown>).digest;
            if (typeof d === "string") {
              referencedDigests.add(d.toLowerCase());
            }
          }
        }
      }
    }
    for (let i = 0; i < packs.length; i++) {
      if (!referencedDigests.has(packs[i].digestHex)) {
        throw new StoreHttpError(
          400,
          "invalid_input",
          `inline_packs[${i}].digest is not referenced by tail.packs`,
        );
      }
    }
  }

  return { body, packs };
}

function isChecksumError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message.toLowerCase() : String(err).toLowerCase();
  return (
    msg.includes("checksum") ||
    msg.includes("sha256") ||
    msg.includes("sha-256") ||
    msg.includes("digest") ||
    msg.includes("mismatch")
  );
}

/**
 * Validates and uploads inline packs concurrently into R2 (with native SHA-256 verification)
 * before running the standard `commit/fused` Durable Object transaction.
 */
export async function handleFusedInlineCommit(
  ctx: DurableObjectState,
  bucket: R2Bucket,
  buf: ArrayBuffer,
  nowMs: number,
  waitForSnapshotGate: () => Promise<void>,
): Promise<{
  status: number;
  body: Record<string, unknown>;
  incarnation: number;
  headSeq: number;
}> {
  const parsed = parseInlineCommitFrame(buf);
  const { cfMeta, historyMeta } = requireInitialized(ctx.storage.sql);
  const reqInc = optionalInt(parsed.body.catalog_incarnation, "catalog_incarnation");
  if (reqInc !== null && reqInc !== historyMeta.catalog_incarnation) {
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

  if (parsed.packs.length > 0) {
    const r2Prefix = cfMeta.r2_prefix;
    try {
      await Promise.all(
        parsed.packs.map((p) =>
          bucket.put(`${r2Prefix}${packObjectKey(p.digestHex)}`, p.slice, {
            sha256: toSqlBlob(p.digestBytes),
          }),
        ),
      );
    } catch (err) {
      if (isChecksumError(err)) {
        throw new StoreHttpError(400, "integrity", "inline pack sha256 mismatch");
      }
      throw err;
    }
  }

  // Re-wait in case POST /v1/snapshot acquired snapshotMutationGate while R2 puts were in flight.
  await waitForSnapshotGate();
  return runFusedCommit(ctx, parsed.body, nowMs);
}
