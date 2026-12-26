import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import worker from "../src/index";
import { MAX_SYNC_PAGE_BYTES, readSyncPageRaw } from "../src/changelog";
import { ensureSchema } from "../src/schema";
import { createSnapshot } from "../src/snapshot";
import { VALID_LOCATION_HINTS, WorkerEnv } from "../src/types";
import { apiRequest, bytesToB64, initStore, makeHex, makePackDirectoryB64, TEST_TOKEN } from "./helpers";

function uniqueId(ns: number, idx: number): string {
  const b = new Uint8Array(32);
  const dv = new DataView(b.buffer);
  dv.setUint32(0, ns, false);
  dv.setUint32(4, idx, false);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

describe("V-10 MVCC 2-phase snapshot, auto-snapshot alarm, raw 4 MiB /v1/sync & V-13 locationHint", () => {
  it("migrates legacy tables without published_seq idempotently", async () => {
    const storeKey = "v10-published-seq-migration";
    await initStore(storeKey, makeHex(0x11, 32), "v10-mig/");
    const stub = env.STORE_DO.get(env.STORE_DO.idFromName(storeKey));

    const result = await runInDurableObject(stub, async (_instance, state) => {
      const sql = state.storage.sql;
      const colsBefore = sql
        .exec<{ name: string }>("PRAGMA table_info(pack)")
        .toArray()
        .map((r) => r.name);

      // Simulate legacy schema lacking published_seq on all 3 tables.
      sql.exec("DROP TRIGGER IF EXISTS pack_immutable_update");
      sql.exec("DROP TRIGGER IF EXISTS pack_immutable_delete");
      sql.exec("ALTER TABLE object_location DROP COLUMN published_seq");
      sql.exec("ALTER TABLE inode_value_block DROP COLUMN published_seq");
      sql.exec("ALTER TABLE pack DROP COLUMN published_seq");

      ensureSchema(sql);
      ensureSchema(sql);

      const getCols = (t: string): string[] =>
        sql
          .exec<{ name: string }>(`PRAGMA table_info(${t})`)
          .toArray()
          .map((r) => r.name);

      return {
        colsBefore,
        packCols: getCols("pack"),
        objCols: getCols("object_location"),
        inodeCols: getCols("inode_value_block"),
      };
    });

    expect(result.colsBefore).toContain("published_seq");
    expect(result.packCols).toContain("published_seq");
    expect(result.objCols).toContain("published_seq");
    expect(result.inodeCols).toContain("published_seq");
  });

  it("isolates concurrent post-gate publishes (even pre-reserved pack_id < next_pack_id) from .ndjson.gz and .lfsnap", async () => {
    const storeKey = "v10-mvcc-snapshot-isolation";
    await initStore(storeKey, makeHex(0x22, 32), "v10-mvcc/");
    const stub = env.STORE_DO.get(env.STORE_DO.idFromName(storeKey));

    // Pre-reserve pack_id 1..4 and ordinals 1..100 BEFORE snapshot.
    const reserve = await apiRequest(storeKey, "/v1/reserve", {
      body: { packs: 4, ordinals: 100 },
    });
    expect(reserve.status).toBe(200);

    // Publish ONLY pack_id=1, object A, inode_value_block [1..4] before snapshot.
    const pubBefore = await apiRequest(storeKey, "/v1/publish", {
      body: {
        packs: [
          {
            pack_id: 1,
            domain: 0,
            digest: uniqueId(10, 1),
            length: 256,
            directory_b64: makePackDirectoryB64(0, 256, 1),
          },
        ],
        objects: [
          {
            object_id: uniqueId(20, 1),
            role: 1,
            canonical_length: 64,
            pack_id: 1,
            group_number: 0,
            record_number: 0,
          },
        ],
        inode_values: [
          {
            first_ordinal: 1,
            last_ordinal: 4,
            body_b64: bytesToB64(new Uint8Array(16).fill(0xaa)),
          },
        ],
        signatures: [],
      },
    });
    expect(pubBefore.status).toBe(200);
    const snapSeqExpected = pubBefore.json.head_seq as number;

    const leakedPackId = 2; // < snapNextPackId (5)!
    const leakedObjHex = uniqueId(20, 2);
    const leakedPackDigest = uniqueId(10, 2);

    const check = await runInDurableObject(stub, async (instance, state) => {
      const mem = new Map<string, Uint8Array>();
      const slowBucket = new Proxy(env.PACKS_BUCKET, {
        get(target, prop, receiver) {
          if (prop === "put") {
            return async (key: string, value: ArrayBuffer | ArrayBufferView | ReadableStream) => {
              await new Promise((r) => setTimeout(r, 80));
              const bytes =
                value instanceof Uint8Array
                  ? value.slice()
                  : value instanceof ArrayBuffer
                    ? new Uint8Array(value.slice(0))
                    : ArrayBuffer.isView(value)
                      ? new Uint8Array(
                          value.buffer.slice(value.byteOffset, value.byteOffset + value.byteLength),
                        )
                      : new Uint8Array(await new Response(value).arrayBuffer());
              mem.set(key, bytes);
              return null;
            };
          }
          const val = Reflect.get(target, prop, receiver);
          return typeof val === "function" ? val.bind(target) : val;
        },
      });

      let gateReleased!: () => void;
      const gate = new Promise<void>((resolve) => {
        gateReleased = resolve;
      });

      const snapPromise = createSnapshot(state, slowBucket, false, () => {
        gateReleased();
      });

      // Wait until Phase 1 releases the gate, then publish pre-reserved pack_id=2
      // BEFORE Phase 2 finishes reading pack / object_location / inode_value_block.
      await gate;
      const pubDuring = await instance.fetch(
        new Request("https://do.internal/v1/publish", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            packs: [
              {
                pack_id: leakedPackId,
                domain: 0,
                digest: leakedPackDigest,
                length: 256,
                directory_b64: makePackDirectoryB64(0, 256, 1),
              },
            ],
            objects: [
              {
                object_id: leakedObjHex,
                role: 1,
                canonical_length: 99,
                pack_id: leakedPackId,
                group_number: 0,
                record_number: 0,
              },
            ],
            inode_values: [
              {
                first_ordinal: 10,
                last_ordinal: 14,
                body_b64: bytesToB64(new Uint8Array(16).fill(0xbb)),
              },
            ],
            signatures: [],
          }),
        }),
      );
      const pubDuringJson = (await pubDuring.json()) as { head_seq: number };
      const snap = await snapPromise;

      const gz = mem.get(snap.snapshot_key)!;
      const ndjsonText = await new Response(
        new Blob([gz]).stream().pipeThrough(new DecompressionStream("gzip")),
      ).text();
      const binBytes = mem.get(snap.bin_snapshot_key)!;

      // Verify published_seq was stamped in SQLite.
      const seqRows = state.storage.sql
        .exec<{ pack_id: number; published_seq: number }>(
          "SELECT pack_id, published_seq FROM pack ORDER BY pack_id",
        )
        .toArray();

      const pack1Digest = uniqueId(10, 1);
      const obj1Hex = uniqueId(20, 1);
      const containsBytes = (haystack: Uint8Array, needleHex: string): boolean => {
        const needle = new Uint8Array(needleHex.length / 2);
        for (let i = 0; i < needle.length; i++) {
          needle[i] = Number.parseInt(needleHex.slice(i * 2, i * 2 + 2), 16);
        }
        outer: for (let i = 0; i <= haystack.length - needle.length; i++) {
          for (let j = 0; j < needle.length; j++) {
            if (haystack[i + j] !== needle[j]) continue outer;
          }
          return true;
        }
        return false;
      };

      return {
        pubDuringStatus: pubDuring.status,
        pubDuringSeq: pubDuringJson.head_seq,
        snapSeq: snap.snapshot_seq,
        seqRows,
        ndjsonHasPack1: ndjsonText.includes(pack1Digest),
        ndjsonHasObj1: ndjsonText.includes(obj1Hex),
        ndjsonHasLeakedPack: ndjsonText.includes(leakedPackDigest),
        ndjsonHasLeakedObj: ndjsonText.includes(leakedObjHex),
        ndjsonHasLeakedInode: ndjsonText.includes(bytesToB64(new Uint8Array(16).fill(0xbb))),
        binHasPack1: containsBytes(binBytes, pack1Digest),
        binHasObj1: containsBytes(binBytes, obj1Hex),
        binHasLeakedPack: containsBytes(binBytes, leakedPackDigest),
        binHasLeakedObj: containsBytes(binBytes, leakedObjHex),
      };
    });

    expect(check.pubDuringStatus).toBe(200);
    expect(check.snapSeq).toBe(snapSeqExpected);
    expect(check.pubDuringSeq).toBeGreaterThan(snapSeqExpected);
    expect(check.seqRows).toEqual([
      { pack_id: 1, published_seq: snapSeqExpected },
      { pack_id: 2, published_seq: check.pubDuringSeq },
    ]);
    expect(check.ndjsonHasPack1).toBe(true);
    expect(check.ndjsonHasObj1).toBe(true);
    expect(check.ndjsonHasLeakedPack).toBe(false);
    expect(check.ndjsonHasLeakedObj).toBe(false);
    expect(check.ndjsonHasLeakedInode).toBe(false);
    expect(check.binHasPack1).toBe(true);
    expect(check.binHasObj1).toBe(true);
    expect(check.binHasLeakedPack).toBe(false);
    expect(check.binHasLeakedObj).toBe(false);
  });

  it("caps /v1/sync at 4 MiB using raw UTF-8 splicing and always returns >= 1 entry", async () => {
    const storeKey = "v10-raw-sync-cap";
    await initStore(storeKey, makeHex(0x33, 32), "v10-sync/");
    const stub = env.STORE_DO.get(env.STORE_DO.idFromName(storeKey));

    // Seed 6 entries of ~900 KiB each (~5.4 MiB total, exceeding 4 MiB MAX_SYNC_PAGE_BYTES)
    // plus verify a single entry larger than maxBytes is still returned.
    const bigText = "x".repeat(900 * 1024);
    await runInDurableObject(stub, async (_instance, state) => {
      const sql = state.storage.sql;
      const enc = new TextEncoder();
      for (let i = 1; i <= 6; i++) {
        const payload = enc.encode(JSON.stringify({ idx: i, blob: bigText }));
        sql.exec(
          "INSERT INTO change_log (kind, payload, created_ms) VALUES (?, ?, ?)",
          "test_big",
          payload,
          1000 + i,
        );
      }
      sql.exec("UPDATE cf_store_meta SET head_seq = 6 WHERE id = 1");

      // Direct check: when maxBytes < single entry size, still returns exactly 1 entry.
      const tinyCap = readSyncPageRaw(sql, 0, 10, 1024);
      const tinyParsed = JSON.parse(new TextDecoder().decode(tinyCap.body)) as {
        entries: Array<{ seq: number; kind: string; payload: { idx: number; blob: string } }>;
        has_more: boolean;
      };
      expect(tinyParsed.entries.length).toBe(1);
      expect(tinyParsed.entries[0].seq).toBe(1);
      expect(tinyParsed.entries[0].payload.blob.length).toBe(bigText.length);
      expect(tinyParsed.has_more).toBe(true);
    });

    const page1 = await apiRequest(storeKey, "/v1/sync?after_seq=0&limit=512", {
      method: "GET",
    });
    expect(page1.status).toBe(200);
    expect(page1.text.length).toBeLessThanOrEqual(MAX_SYNC_PAGE_BYTES + 256);
    expect(page1.json.has_more).toBe(true);
    const p1Entries = page1.json.entries as Array<{ seq: number; payload: { idx: number } }>;
    expect(p1Entries.length).toBe(4);
    expect(p1Entries.map((e) => e.seq)).toEqual([1, 2, 3, 4]);

    const page2 = await apiRequest(storeKey, "/v1/sync?after_seq=4&limit=512", {
      method: "GET",
    });
    expect(page2.status).toBe(200);
    expect(page2.json.has_more).toBe(false);
    const p2Entries = page2.json.entries as Array<{ seq: number; payload: { idx: number } }>;
    expect(p2Entries.map((e) => e.seq)).toEqual([5, 6]);
  });

  it("auto-snapshots in DO alarm(), retains 512 trailing change_log entries, and preserves earlier GC alarms", async () => {
    const storeKey = "v10-auto-snapshot-alarm";
    await initStore(storeKey, makeHex(0x44, 32), "v10-alarm/");
    const stub = env.STORE_DO.get(env.STORE_DO.idFromName(storeKey));

    // Seed 600 change_log entries (> 256 default interval and > 512 trailing window).
    const seeded = await runInDurableObject(stub, async (instance, state) => {
      const sql = state.storage.sql;
      const enc = new TextEncoder();
      const reservePayload = enc.encode(JSON.stringify({ next_pack_id: 1, next_ordinal: 1 }));
      for (let i = 1; i <= 599; i++) {
        sql.exec(
          "INSERT INTO change_log (kind, payload, created_ms) VALUES ('reserve', ?, ?)",
          reservePayload,
          1000 + i,
        );
      }
      sql.exec("UPDATE cf_store_meta SET head_seq = 599 WHERE id = 1");

      // Trigger entry #600 via HTTP reserve -> schedules auto-snapshot alarm (+5000ms).
      const resp = await instance.fetch(
        new Request("https://do.internal/v1/reserve", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ packs: 1 }),
        }),
      );
      const alarmAfterWrite = await state.storage.getAlarm();

      // Verify an earlier GC alarm (+10ms) is NOT clobbered by another write.
      const earlyAlarm = Date.now() + 50;
      await state.storage.setAlarm(earlyAlarm);
      await instance.fetch(
        new Request("https://do.internal/v1/reserve", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ packs: 1 }),
        }),
      );
      const alarmPreserved = await state.storage.getAlarm();

      // Fire alarm() -> runs auto-snapshot with 512 trailing change_log window.
      await instance.alarm();

      const meta = sql
        .exec<{ head_seq: number; snapshot_seq: number; compacted_seq: number }>(
          "SELECT head_seq, snapshot_seq, compacted_seq FROM cf_store_meta WHERE id = 1",
        )
        .one();
      const minSeq = sql
        .exec<{ min_seq: number }>("SELECT MIN(seq) AS min_seq FROM change_log")
        .one().min_seq;
      const count = sql
        .exec<{ cnt: number }>("SELECT COUNT(*) AS cnt FROM change_log")
        .one().cnt;

      return {
        reserveStatus: resp.status,
        alarmAfterWrite,
        earlyAlarm,
        alarmPreserved,
        meta,
        minSeq,
        count,
      };
    });

    expect(seeded.reserveStatus).toBe(200);
    expect(seeded.alarmAfterWrite).not.toBeNull();
    expect(seeded.alarmPreserved).toBe(seeded.earlyAlarm);
    expect(seeded.meta.head_seq).toBe(601);
    expect(seeded.meta.snapshot_seq).toBe(601);
    expect(seeded.meta.compacted_seq).toBe(601 - 512);
    expect(seeded.minSeq).toBe(601 - 512 + 1);
    expect(seeded.count).toBe(512);

    // Warm peer slightly behind (at seq 500) delta-syncs without reset_required.
    const warmSync = await apiRequest(storeKey, "/v1/sync?after_seq=500&limit=256", {
      method: "GET",
    });
    expect(warmSync.status).toBe(200);
    expect(warmSync.json.reset_required).toBe(false);

    // Very stale peer (at seq 50 < 89) hits reset_required.
    const staleSync = await apiRequest(storeKey, "/v1/sync?after_seq=50&limit=256", {
      method: "GET",
    });
    expect(staleSync.status).toBe(200);
    expect(staleSync.json.reset_required).toBe(true);
  });

  it("validates, rejects, defaults, and forwards DO locationHint", async () => {
    const capturedCalls: Array<DurableObjectGetOptions | undefined> = [];
    const fakeNs = {
      idFromName: (name: string) => ({ name }) as unknown as DurableObjectId,
      get: (_id: DurableObjectId, options?: DurableObjectGetOptions) => {
        capturedCalls.push(options);
        return {
          fetch: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
        } as unknown as DurableObjectStub;
      },
    } as unknown as DurableObjectNamespace;

    const makeEnv = (defaultHint?: string): WorkerEnv => ({
      STORE_DO: fakeNs,
      PACKS_BUCKET: env.PACKS_BUCKET,
      LAYERFS_AUTH_TOKEN: TEST_TOKEN,
      LAYERFS_DEFAULT_LOCATION_HINT: defaultHint,
    });

    const call = async (headerHint: string | null, defaultHint?: string): Promise<Response> => {
      const headers = new Headers({ Authorization: `Bearer ${TEST_TOKEN}` });
      if (headerHint !== null) {
        headers.set("X-Layerfs-Location-Hint", headerHint);
      }
      return worker.fetch(
        new Request("https://worker.test/stores/loc-store/v1/health", { headers }),
        makeEnv(defaultHint),
      );
    };

    // All allowlisted hints pass and normalize to lowercase.
    for (const hint of VALID_LOCATION_HINTS) {
      const res = await call(` ${hint.toUpperCase()} `);
      expect(res.status).toBe(200);
      expect(capturedCalls[capturedCalls.length - 1]).toEqual({ locationHint: hint });
    }

    // Invalid header rejected with 400 invalid_input without calling DO.
    const beforeBad = capturedCalls.length;
    const badRes = await call("mars");
    expect(badRes.status).toBe(400);
    const badJson = (await badRes.json()) as { error: { code: string } };
    expect(badJson.error.code).toBe("invalid_input");
    expect(capturedCalls.length).toBe(beforeBad);

    // Fallback to LAYERFS_DEFAULT_LOCATION_HINT when header omitted.
    const defRes = await call(null, "enam");
    expect(defRes.status).toBe(200);
    expect(capturedCalls[capturedCalls.length - 1]).toEqual({ locationHint: "enam" });

    // Header overrides default env hint.
    const ovrRes = await call("apac", "enam");
    expect(ovrRes.status).toBe(200);
    expect(capturedCalls[capturedCalls.length - 1]).toEqual({ locationHint: "apac" });

    // No header and no default calls get(id) with no options.
    const noneRes = await call(null);
    expect(noneRes.status).toBe(200);
    expect(capturedCalls[capturedCalls.length - 1]).toBeUndefined();
  });
});
