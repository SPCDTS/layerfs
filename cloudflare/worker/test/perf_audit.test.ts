import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { runGcAlarmStep, startGcRun } from "../src/gc";
import { markObjectsBatch } from "../src/gc_mark";
import { createSnapshot, fetchSnapshotStream } from "../src/snapshot";
import { hexToBytes, toSqlBlob } from "../src/types";
import { apiRequest, bytesToB64, initStore, makeHex, makeIdHex, makePackDirectoryB64, makeTaggedHex } from "./helpers";

describe("LayerfsStoreDO SQLite query-plan & performance audit", () => {
  it("uses indexes with zero full-table scans or temp B-tree sorts on hot queries", async () => {
    const storeKey = "perf-eqp-audit";
    await initStore(storeKey, makeHex(0x55, 32), "eqp/");
    const stub = env.STORE_DO.get(env.STORE_DO.idFromName(storeKey));

    const plans = await runInDurableObject(stub, async (_instance, state) => {
      const sql = state.storage.sql;
      const queries: Array<{ name: string; query: string; params: SqlStorageValue[] }> = [
        {
          name: "requireInitialized",
          query: `SELECT c.schema_version, h.catalog_id, p.next_pack_id
                  FROM cf_store_meta c
                  JOIN history_meta h ON h.id = 1
                  JOIN store_policy p ON p.id = 1
                  WHERE c.id = 1`,
          params: [],
        },
        {
          name: "pack_by_digest",
          query: `SELECT COUNT(*) AS cnt FROM pack p
                  WHERE p.digest = X'0000000000000000000000000000000000000000000000000000000000000000'
                    AND p.pack_id != 1`,
          params: [],
        },
        {
          name: "pack_by_digest_batched_gc",
          query: `SELECT p.digest, p.pack_id FROM pack p
                  WHERE p.digest IN (
                    X'0000000000000000000000000000000000000000000000000000000000000000',
                    X'1111111111111111111111111111111111111111111111111111111111111111'
                  )
                  AND NOT EXISTS (
                    SELECT 1 FROM pack_gc g WHERE g.pack_id = p.pack_id AND g.deleted_at_ms IS NOT NULL
                  )`,
          params: [],
        },
        {
          name: "inode_value_block_bounded_range",
          query: `SELECT first_ordinal, last_ordinal, body
                  FROM inode_value_block
                  WHERE first_ordinal BETWEEN 1 AND 100 AND last_ordinal >= 10
                  ORDER BY first_ordinal`,
          params: [],
        },
        {
          name: "inode_value_block_overlap_cte",
          query: `WITH ranges(lo, hi, req) AS (VALUES (1, 10, 1), (746, 1005, 1000))
                  SELECT 1 FROM ranges r
                  JOIN inode_value_block b
                    ON b.first_ordinal BETWEEN r.lo AND r.hi AND b.last_ordinal >= r.req
                  LIMIT 1`,
          params: [],
        },
        {
          name: "change_log_sync",
          query: `SELECT seq, kind, payload, created_ms
                  FROM change_log WHERE seq > 0 ORDER BY seq ASC LIMIT 257`,
          params: [],
        },
        {
          name: "change_log_min_seq",
          query: `SELECT MIN(seq) AS min_seq FROM change_log`,
          params: [],
        },
        {
          name: "kept_node_kind_node",
          query: `SELECT 1 FROM kept_node k WHERE k.kind = 'commit' AND k.node_id = X'120000000000000000000000000000000000000000000000000000000000000000'`,
          params: [],
        },
        {
          name: "commit_by_attempt",
          query: `SELECT commit_id FROM "commit" WHERE attempt = X'00000000000000000000000000000000'`,
          params: [],
        },
        {
          name: "branch_snapshot",
          query: `SELECT b.branch_id, b.layer_stack_id, b.name, b.base_layer_id, b.head_commit_id, b.forked_from_id,
                         s.scope_id, s.profile_id, l.root_id AS base_root_id,
                         c.root_id AS head_root_id
                  FROM branch b
                  JOIN layer_stack s ON s.layer_stack_id = b.layer_stack_id
                  JOIN layer l ON l.layer_id = b.base_layer_id
                  LEFT JOIN "commit" c ON c.commit_id = b.head_commit_id
                  WHERE b.branch_id = X'1100000000000000000000000000000000'
                    AND NOT EXISTS (SELECT 1 FROM branch_retired r WHERE r.branch_id = b.branch_id)
                    AND NOT EXISTS (SELECT 1 FROM layer_stack_retired d WHERE d.layer_stack_id = b.layer_stack_id)`,
          params: [],
        },
        {
          name: "gc_intent_active_store",
          query: `SELECT op_id FROM gc_intent WHERE state <> 'done' AND op_id <> X'00000000000000000000000000000000'`,
          params: [],
        },
        {
          name: "gc_intent_active_branch",
          query: `SELECT op_id FROM gc_intent
                  WHERE state <> 'done'
                    AND (scope_kind = 'store' OR (scope_kind = 'project' AND scope_id = X'3100000000000000000000000000000000') OR (scope_kind = 'branch' AND scope_id = X'1100000000000000000000000000000000'))
                    AND op_id <> X'00000000000000000000000000000000'`,
          params: [],
        },
        {
          name: "gc_intent_active_machine",
          query: `SELECT op_id FROM gc_intent WHERE state <> 'done' AND machine = 'host-1'`,
          params: [],
        },
        {
          name: "gc_intent_done_prune",
          query: `SELECT op_id FROM gc_intent
                  WHERE state = 'done' AND scope_kind = 'store' AND scope_id = X'0000000000000000000000000000000000000000000000000000000000000000'
                  ORDER BY updated_ms DESC, op_id DESC LIMIT 100`,
          params: [],
        },
        {
          name: "gc_mark_queue_pending",
          query: `SELECT object_id FROM gc_mark_queue WHERE state = 0 LIMIT 20`,
          params: [],
        },
        {
          name: "pack_gc_pending",
          query: `SELECT pack_id, digest, grace_until_ms FROM pack_gc
                  WHERE deleted_at_ms IS NULL AND pack_id > 0 AND (grace_until_ms IS NULL OR grace_until_ms <= 100)
                  ORDER BY pack_id ASC LIMIT 50`,
          params: [],
        },
        {
          name: "mount_lease_expires",
          query: `SELECT MAX(expires_ms) AS max_exp FROM mount_lease WHERE expires_ms > 0`,
          params: [],
        },
        {
          name: "snapshot_layer_order",
          query: `SELECT layer_id FROM layer ORDER BY history_serial, layer_id`,
          params: [],
        },
        {
          name: "snapshot_commit_order",
          query: `SELECT commit_id FROM "commit" ORDER BY history_serial, commit_id`,
          params: [],
        },
        {
          name: "snapshot_commit_keyset_page",
          query: `SELECT commit_id FROM "commit" WHERE (history_serial, commit_id) > (1, X'120000000000000000000000000000000000000000000000000000000000000000') ORDER BY history_serial, commit_id LIMIT 256`,
          params: [],
        },
      ];

      return queries.map((q) => ({
        name: q.name,
        details: sql
          .exec<{ detail: string }>(`EXPLAIN QUERY PLAN ${q.query}`, ...q.params)
          .toArray()
          .map((r) => r.detail),
      }));
    });

    for (const p of plans) {
      const joined = p.details.join(" | ");
      expect(joined, `Temp B-tree in ${p.name}: ${joined}`).not.toContain("USE TEMP B-TREE");
      if (
        p.name === "snapshot_layer_order" ||
        p.name === "snapshot_commit_order" ||
        p.name === "snapshot_commit_keyset_page" ||
        p.name === "gc_intent_active_store" ||
        p.name === "gc_intent_active_branch" ||
        p.name === "gc_mark_queue_pending"
      ) {
        // Snapshot walks history_serial index; partial-index queries scan only matching subset
        expect(joined, `Expected index usage in ${p.name}: ${joined}`).toContain("USING");
      } else if (p.name === "inode_value_block_overlap_cte") {
        expect(joined, `Expected PK search on inode_value_block: ${joined}`).toContain(
          "SEARCH b USING INTEGER PRIMARY KEY",
        );
      } else {
        expect(joined, `Full table SCAN in ${p.name}: ${joined}`).not.toMatch(/\bSCAN\b/);
      }
    }
  });

  it("detects inode_value_block overlaps accurately across merged contiguous and sparse >30 ranges", async () => {
    const storeKey = "perf-overlap-check";
    await initStore(storeKey, makeHex(0x66, 32), "overlap/");
    const res = await apiRequest(storeKey, "/v1/reserve", { body: { packs: 2, ordinals: 500 } });
    expect(res.status).toBe(200);

    // Publish 35 non-contiguous blocks (spanning >30 rangesPerChunk boundary)
    const sparseBlocks = [];
    for (let i = 0; i < 35; i++) {
      const ord = 1 + i * 10;
      sparseBlocks.push({
        first_ordinal: ord,
        last_ordinal: ord + 2,
        body_b64: bytesToB64(new Uint8Array(12).fill(i & 0xff)),
      });
    }
    const pub1 = await apiRequest(storeKey, "/v1/publish", {
      body: { packs: [], objects: [], inode_values: sparseBlocks, signatures: [] },
    });
    expect(pub1.status).toBe(200);

    // Contiguous blocks filling gaps [4..9] and [14..19] must succeed
    const pubGap = await apiRequest(storeKey, "/v1/publish", {
      body: {
        packs: [],
        objects: [],
        inode_values: [
          { first_ordinal: 4, last_ordinal: 6, body_b64: bytesToB64(new Uint8Array(12).fill(1)) },
          { first_ordinal: 7, last_ordinal: 9, body_b64: bytesToB64(new Uint8Array(12).fill(2)) },
          { first_ordinal: 14, last_ordinal: 19, body_b64: bytesToB64(new Uint8Array(12).fill(3)) },
        ],
        signatures: [],
      },
    });
    expect(pubGap.status).toBe(200);

    // Contiguous merge [338..340] + [341..343] overlaps block 34 (341..343) on the second chunk (>30 ranges)
    const pubOverlap = await apiRequest(storeKey, "/v1/publish", {
      body: {
        packs: [],
        objects: [],
        inode_values: [
          { first_ordinal: 338, last_ordinal: 340, body_b64: bytesToB64(new Uint8Array(12).fill(4)) },
          { first_ordinal: 341, last_ordinal: 342, body_b64: bytesToB64(new Uint8Array(12).fill(5)) },
        ],
        signatures: [],
      },
    });
    expect(pubOverlap.status).toBe(409);

    // Also verify fused commit with 24 and 240 objects works cleanly without per-object ancestor queries
    const stackId = makeTaggedHex(0x31, 10, 17);
    const branchId = makeTaggedHex(0x11, 11, 17);
    const genesisRoot = makeIdHex(101);
    const scope = makeIdHex(102);
    const profile = makeIdHex(103);
    const initStack = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "initialize_layerstack",
        stack: stackId,
        name: "overlap-proj",
        scope,
        profile,
        genesis_root: genesisRoot,
        logical: 0,
      },
    });
    expect(initStack.status).toBe(200);
    const baseLayerId = (initStack.json.result as { stack: { head_layer: string } }).stack.head_layer;
    const fork = await apiRequest(storeKey, "/v1/history/op", {
      body: { op: "fork", stack: stackId, branch: branchId, name: "main", source: { kind: "layer", layer: baseLayerId } },
    });
    expect(fork.status).toBe(200);

    const fused = await apiRequest(storeKey, "/v1/commit/fused", {
      body: {
        catalog_incarnation: 1,
        branch: branchId,
        expected_head: null,
        expected_base: baseLayerId,
        expected_root: genesisRoot,
        candidate_root: makeIdHex(200),
        profile,
        scope,
        tail: {
          packs: [{ pack_id: 1, domain: 0, digest: makeIdHex(201), length: 128, directory_b64: makePackDirectoryB64(0, 128, 1) }],
          objects: Array.from({ length: 40 }, (_, i) => ({
            object_id: makeIdHex(300 + i),
            role: 1,
            canonical_length: 64,
            pack_id: 1,
            group_number: 0,
            record_number: i,
          })),
          inode_values: [],
          signatures: [],
        },
        meta: { via: 1, attempt: makeIdHex(400, 16) },
      },
    });
    expect(fused.status).toBe(200);
    expect(fused.json.outcome).toBe("committed");
  });

  it("streams multi-page (>256 rows, >64 KiB) snapshots through gzip NDJSON cleanly", async () => {
    const storeKey = "perf-stream-snapshot";
    await initStore(storeKey, makeHex(0x77, 32), "snap-stream/");
    const res = await apiRequest(storeKey, "/v1/reserve", { body: { packs: 1, ordinals: 600 } });
    expect(res.status).toBe(200);

    // Insert 400 objects (>256 SNAPSHOT_PAGE_ROWS) and 200 inode_value_blocks (>64 KiB NDJSON total)
    const uniqueId = (ns: number, idx: number): string => {
      const b = new Uint8Array(32);
      const dv = new DataView(b.buffer);
      dv.setUint32(0, ns, false);
      dv.setUint32(4, idx, false);
      return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
    };
    const objects = Array.from({ length: 400 }, (_, i) => ({
      object_id: uniqueId(10, i),
      role: 1,
      canonical_length: 128 + i,
      pack_id: 1,
      group_number: i % 16,
      record_number: i,
    }));
    const inodeValues = Array.from({ length: 200 }, (_, i) => ({
      first_ordinal: i * 2 + 1,
      last_ordinal: i * 2 + 2,
      body_b64: bytesToB64(new Uint8Array(256).fill(i & 0xff)),
    }));
    const pub = await apiRequest(storeKey, "/v1/publish", {
      body: {
        packs: [
          {
            pack_id: 1,
            domain: 0,
            digest: makeIdHex(999),
            length: 256,
            directory_b64: makePackDirectoryB64(0, 256, 1),
          },
        ],
        objects,
        inode_values: inodeValues,
        signatures: [],
      },
    });
    expect(pub.status).toBe(200);

    const snap = await apiRequest(storeKey, "/v1/snapshot", { body: { compact: false } });
    expect(snap.status).toBe(200);
    // 3 meta rows + 1 pack + 400 objects + 200 inode_value_blocks = 604 rows
    expect(snap.json.row_count).toBe(604);

    const dl = await apiRequest(storeKey, "/v1/snapshot", { method: "GET" });
    expect(dl.status).toBe(200);
    const lines = dl.text.trim().split("\n").map((l) => JSON.parse(l) as Record<string, unknown>);
    expect(lines.length).toBe(606); // header + 604 rows + footer
    expect(lines[0].type).toBe("header");
    expect(lines[lines.length - 1].type).toBe("footer");
    expect(lines[lines.length - 1].row_count).toBe(604);
    const objRows = lines.filter((l) => l.type === "row" && l.table === "object_location");
    expect(objRows.length).toBe(400);
    const ivbRows = lines.filter((l) => l.type === "row" && l.table === "inode_value_block");
    expect(ivbRows.length).toBe(200);
  });

  it("supports backwards-compatible 1-RTT /v1/open inline delta sync", async () => {
    const storeKey = "perf-open-inline-sync";
    const bindingKey = makeHex(0x88, 32);
    await initStore(storeKey, bindingKey, "open-sync/");

    // 1. Legacy client omitting since_seq gets no sync field (head_seq == 0)
    const legacyOpen0 = await apiRequest(storeKey, "/v1/open", {
      body: { binding_key: bindingKey },
    });
    expect(legacyOpen0.status).toBe(200);
    expect("sync" in legacyOpen0.json).toBe(false);

    // 2. Client passing since_seq == 0 at head_seq == 0 gets inline empty sync in 1 RTT
    const inlineOpen0 = await apiRequest(storeKey, "/v1/open", {
      body: { binding_key: bindingKey, since_seq: 0 },
    });
    expect(inlineOpen0.status).toBe(200);
    expect(inlineOpen0.json.sync).toEqual({
      reset_required: false,
      min_seq: 1,
      entries: [],
      has_more: false,
    });

    // 3. Invalid since_seq or sync_limit returns 400
    const badSeq = await apiRequest(storeKey, "/v1/open", {
      body: { binding_key: bindingKey, since_seq: -1 },
    });
    expect(badSeq.status).toBe(400);

    // 4. Advance head_seq via 4 reserves
    for (let i = 0; i < 4; i++) {
      const r = await apiRequest(storeKey, "/v1/reserve", { body: { packs: 1 } });
      expect(r.status).toBe(200);
    }
    expect((await apiRequest(storeKey, "/v1/open", { body: { binding_key: bindingKey } })).json.head_seq).toBe(4);

    // 5. Warm open at since_seq == 4 returns 0 entries, has_more: false
    const upToDate = await apiRequest(storeKey, "/v1/open", {
      body: { binding_key: bindingKey, since_seq: 4 },
    });
    expect(upToDate.status).toBe(200);
    expect(upToDate.json.head_seq).toBe(4);
    expect(upToDate.json.sync).toEqual({
      reset_required: false,
      min_seq: 1,
      entries: [],
      has_more: false,
    });

    // 6. Stale open at since_seq == 1 with sync_limit == 2 returns seq [2, 3] and has_more: true
    const partial = await apiRequest(storeKey, "/v1/open", {
      body: { binding_key: bindingKey, since_seq: 1, sync_limit: 2 },
    });
    expect(partial.status).toBe(200);
    const partialSync = partial.json.sync as {
      reset_required: boolean;
      min_seq: number;
      entries: Array<{ seq: number }>;
      has_more: boolean;
    };
    expect(partialSync.reset_required).toBe(false);
    expect(partialSync.has_more).toBe(true);
    expect(partialSync.entries.map((e) => e.seq)).toEqual([2, 3]);

    // 7. Catch-up open at since_seq == 1 without small limit returns all [2, 3, 4] in 1 RTT
    const fullDelta = await apiRequest(storeKey, "/v1/open", {
      body: { binding_key: bindingKey, since_seq: 1 },
    });
    expect(fullDelta.status).toBe(200);
    const fullSync = fullDelta.json.sync as {
      reset_required: boolean;
      entries: Array<{ seq: number }>;
      has_more: boolean;
    };
    expect(fullSync.reset_required).toBe(false);
    expect(fullSync.has_more).toBe(false);
    expect(fullSync.entries.map((e) => e.seq)).toEqual([2, 3, 4]);

    // 8. Snapshot + compact advances compacted_seq; since_seq < compacted_seq returns reset_required: true
    const snap = await apiRequest(storeKey, "/v1/snapshot", { body: { compact: true } });
    expect(snap.status).toBe(200);
    const r5 = await apiRequest(storeKey, "/v1/reserve", { body: { packs: 1 } });
    expect(r5.status).toBe(200);

    const compactedOpen = await apiRequest(storeKey, "/v1/open", {
      body: { discover: true, since_seq: 1 },
    });
    expect(compactedOpen.status).toBe(200);
    expect(compactedOpen.json.sync).toEqual({
      reset_required: true,
      min_seq: 5,
      entries: [],
      has_more: false,
    });
  });

  it("scales DO sql.exec counts sub-linearly across 24 vs 240 objects in fused commit", async () => {
    const storeKey = "perf-sql-counter-ladder";
    await initStore(storeKey, makeHex(0x99, 32), "ladder/");
    const stub = env.STORE_DO.get(env.STORE_DO.idFromName(storeKey));

    const stackId = makeTaggedHex(0x31, 41, 17);
    const branchId = makeTaggedHex(0x11, 42, 17);
    const genesisRoot = makeIdHex(501);
    const scope = makeIdHex(502);
    const profile = makeIdHex(503);

    const initStack = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "initialize_layerstack",
        stack: stackId,
        name: "ladder-proj",
        scope,
        profile,
        genesis_root: genesisRoot,
        logical: 0,
      },
    });
    expect(initStack.status).toBe(200);
    const baseLayerId = (initStack.json.result as { stack: { head_layer: string } }).stack.head_layer;

    const forkOk = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "fork",
        stack: stackId,
        branch: branchId,
        name: "main-ladder",
        source: { kind: "layer", layer: baseLayerId },
      },
    });
    expect(forkOk.status).toBe(200);

    const res = await apiRequest(storeKey, "/v1/reserve", { body: { packs: 2, ordinals: 300 } });
    expect(res.status).toBe(200);

    const uniqueId = (ns: number, idx: number): string => {
      const b = new Uint8Array(32);
      const dv = new DataView(b.buffer);
      dv.setUint32(0, ns, false);
      dv.setUint32(4, idx, false);
      return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
    };

    const runCountedFusedCommit = async (
      count: number,
      packId: number,
      ordBase: number,
      expectedHead: string | null,
      expectedRoot: string,
      candidateRoot: string,
    ) => {
      return runInDurableObject(stub, async (instance, state) => {
        const sql = state.storage.sql;
        const origExec = sql.exec.bind(sql);
        let sqlCalls = 0;
        (sql as unknown as { exec: typeof sql.exec }).exec = ((...args: Parameters<typeof sql.exec>) => {
          sqlCalls += 1;
          return origExec(...args);
        }) as typeof sql.exec;

        try {
          const req = new Request("https://do.internal/v1/commit/fused", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              catalog_incarnation: 1,
              branch: branchId,
              expected_head: expectedHead,
              expected_base: baseLayerId,
              expected_root: expectedRoot,
              candidate_root: candidateRoot,
              profile,
              scope,
              tail: {
                packs: [
                  {
                    pack_id: packId,
                    domain: 0,
                    digest: uniqueId(900, packId),
                    length: 256,
                    directory_b64: makePackDirectoryB64(0, 256, 1),
                  },
                ],
                objects: Array.from({ length: count }, (_, i) => ({
                  object_id: uniqueId(packId, i),
                  role: 1,
                  canonical_length: 100 + i,
                  pack_id: packId,
                  group_number: 0,
                  record_number: i,
                })),
                inode_values: Array.from({ length: count }, (_, i) => ({
                  first_ordinal: ordBase + i,
                  last_ordinal: ordBase + i,
                  body_b64: bytesToB64(new Uint8Array(12).fill(i & 0xff)),
                })),
                signatures: [],
              },
              meta: { via: 1, attempt: uniqueId(950, packId).slice(0, 32) },
            }),
          });
          const resp = await instance.fetch(req);
          const json = (await resp.json()) as Record<string, unknown>;
          return { status: resp.status, json, sqlCalls };
        } finally {
          (sql as unknown as { exec: typeof sql.exec }).exec = origExec;
        }
      });
    };

    const root1 = uniqueId(800, 1);
    const arm24 = await runCountedFusedCommit(24, 1, 1, null, genesisRoot, root1);
    expect(arm24.status).toBe(200);
    expect(arm24.json.outcome).toBe("committed");

    const root2 = uniqueId(800, 2);
    const arm240 = await runCountedFusedCommit(
      240,
      2,
      25,
      arm24.json.commit_id as string,
      root1,
      root2,
    );
    expect(arm240.status).toBe(200);
    expect(arm240.json.outcome).toBe("committed");

    // For 240 objects + 240 inode_values (480 rows), chunking keeps sql.exec well below 100 calls
    // (old per-row path executed >480 extra queries for 240 objects + 240 inode_values alone).
    expect(arm240.sqlCalls).toBeLessThan(80);
    // 10x payload growth must add <= ~10x/12 sql.exec overhead (chunked ~12 rows/stmt vs 240x1)
    expect(arm240.sqlCalls - arm24.sqlCalls).toBeLessThan(50);
  });

  it("captures snapshot SQLite pages synchronously before R2 upload (0ms write stall) and supports raw gzip passthrough", async () => {
    const storeKey = "perf-snapshot-nonblocking-gzip";
    await initStore(storeKey, makeHex(0xa2, 32), "snap-fast/");
    const stub = env.STORE_DO.get(env.STORE_DO.idFromName(storeKey));

    const uniqueId = (ns: number, idx: number): string => {
      const b = new Uint8Array(32);
      const dv = new DataView(b.buffer);
      dv.setUint32(0, ns, false);
      dv.setUint32(4, idx, false);
      return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
    };

    await apiRequest(storeKey, "/v1/reserve", { body: { packs: 1, ordinals: 600 } });
    const objects = Array.from({ length: 350 }, (_, i) => ({
      object_id: uniqueId(100, i),
      role: 1,
      canonical_length: 128 + i,
      pack_id: 1,
      group_number: 0,
      record_number: i,
    }));
    const pub = await apiRequest(storeKey, "/v1/publish", {
      body: {
        packs: [
          {
            pack_id: 1,
            domain: 0,
            digest: uniqueId(101, 1),
            length: 256,
            directory_b64: makePackDirectoryB64(0, 256, 1),
          },
        ],
        objects,
        inode_values: [],
        signatures: [],
      },
    });
    expect(pub.status).toBe(200);

    const audit = await runInDurableObject(stub, async (instance, state) => {
      let r2PutStarted = false;
      let r2PutFinished = false;
      let sqlReadDoneBeforePutStart = false;
      let reserveFinishedBeforePutEnd = false;
      let reserveLatencyMs = -1;

      const slowBucket = new Proxy(env.PACKS_BUCKET, {
        get(target, prop, receiver) {
          if (prop === "put") {
            return async (...args: Parameters<R2Bucket["put"]>) => {
              r2PutStarted = true;
              await new Promise((resolve) => setTimeout(resolve, 140));
              const res = await target.put(...args);
              r2PutFinished = true;
              return res;
            };
          }
          const val = Reflect.get(target, prop, receiver);
          return typeof val === "function" ? val.bind(target) : val;
        },
      });

      let releaseGate!: () => void;
      const gate = new Promise<void>((resolve) => {
        releaseGate = resolve;
      });

      const t0 = performance.now();
      const snapPromise = createSnapshot(state, slowBucket, true, () => {
        sqlReadDoneBeforePutStart = !r2PutStarted;
        releaseGate();
      });

      // Concurrent writer waits ONLY on SQL snapshot capture, NOT on 140ms R2 upload!
      await gate;
      const reserveResp = await instance.fetch(
        new Request("https://do.internal/v1/reserve", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ packs: 5 }),
        }),
      );
      reserveLatencyMs = performance.now() - t0;
      reserveFinishedBeforePutEnd = !r2PutFinished;
      const reserveJson = (await reserveResp.json()) as Record<string, unknown>;

      const snap = await snapPromise;

      // Test fetchSnapshotStream with acceptGzip=false, acceptGzip=true, and Request headers
      const uncompressed = await fetchSnapshotStream(state.storage.sql, env.PACKS_BUCKET, null, false);
      const uncompressedText = await new Response(uncompressed.stream).text();

      const compressed = await fetchSnapshotStream(state.storage.sql, env.PACKS_BUCKET, null, true);
      const gzBytes = new Uint8Array(await new Response(compressed.stream).arrayBuffer());
      const gunzippedText = await new Response(
        new Blob([gzBytes]).stream().pipeThrough(new DecompressionStream("gzip")),
      ).text();

      const viaHeader = await fetchSnapshotStream(
        state.storage.sql,
        env.PACKS_BUCKET,
        null,
        new Headers({ "Accept-Encoding": "deflate, gzip;q=0.9" }),
      );
      const viaHeaderBytes = new Uint8Array(await new Response(viaHeader.stream).arrayBuffer());

      return {
        sqlReadDoneBeforePutStart,
        reserveFinishedBeforePutEnd,
        reserveLatencyMs,
        reserveHeadSeq: reserveJson.head_seq as number,
        snap,
        uncompressedFlag: uncompressed.compressed,
        compressedFlag: compressed.compressed,
        viaHeaderFlag: viaHeader.compressed,
        compressedBytesMeta: compressed.compressedBytes,
        gzMagic: [gzBytes[0], gzBytes[1]],
        gzByteLen: gzBytes.byteLength,
        viaHeaderByteLen: viaHeaderBytes.byteLength,
        rawByteLen: new TextEncoder().encode(uncompressedText).byteLength,
        identicalContent: gunzippedText === uncompressedText,
        uncompressedText,
      };
    });

    expect(audit.sqlReadDoneBeforePutStart).toBe(true);
    expect(audit.reserveFinishedBeforePutEnd).toBe(true);
    // Reserve completed well before the 140ms simulated R2 PUT finished
    expect(audit.reserveLatencyMs).toBeLessThan(90);
    // Concurrent reserve got snapshot_seq + 1, and snapshot remained exact point-in-time at snapshot_seq
    expect(audit.reserveHeadSeq).toBe(audit.snap.snapshot_seq + 1);
    expect(audit.snap.head_seq).toBe(audit.snap.snapshot_seq + 1);

    const snapLines = audit.uncompressedText
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l) as { type: string; table?: string; row?: Record<string, unknown> });
    const policyRow = snapLines.find((l) => l.table === "store_policy")!.row!;
    // Before concurrent reserve(5), next_pack_id was 2 (not 7!)
    expect(policyRow.next_pack_id).toBe(2);

    // Gzip passthrough verification
    expect(audit.uncompressedFlag).toBe(false);
    expect(audit.compressedFlag).toBe(true);
    expect(audit.viaHeaderFlag).toBe(true);
    expect(audit.gzMagic).toEqual([0x1f, 0x8b]);
    expect(audit.gzByteLen).toBe(audit.compressedBytesMeta);
    expect(audit.viaHeaderByteLen).toBe(audit.gzByteLen);
    expect(audit.identicalContent).toBe(true);
    // Gzip passthrough transfers >5x fewer wire bytes than uncompressed NDJSON
    expect(audit.rawByteLen / audit.gzByteLen).toBeGreaterThan(5);
  });

  it("fetches 16 R2 pack groups concurrently via Promise.all with coalesced byte ranges and batched delta-base SQL lookups", async () => {
    const storeKey = "perf-gc-parallel-r2";
    await initStore(storeKey, makeHex(0xb3, 32), "gc-par/");
    const stub = env.STORE_DO.get(env.STORE_DO.idFromName(storeKey));

    const hexToU8 = (hex: string): Uint8Array => hexToBytes(hex);
    const wrapLfso = (value: Uint8Array): Uint8Array => {
      const out = new Uint8Array(13 + value.length);
      out.set([0x4c, 0x46, 0x53, 0x4f, 1], 0);
      const dv = new DataView(out.buffer);
      dv.setUint32(5, value.length + 4, false);
      dv.setUint32(9, value.length, false);
      out.set(value, 13);
      return out;
    };
    const makeExtentLeaf = (chunkHex: string): Uint8Array => {
      const exVal = new Uint8Array(31 + 40);
      exVal.set(new TextEncoder().encode("LFS4MAP\0"), 0);
      const exDv = new DataView(exVal.buffer);
      exDv.setUint16(8, 3, false);
      exVal[10] = 0x08;
      exDv.setUint16(13, 1, false);
      exDv.setBigUint64(15, 8n, false);
      exDv.setBigUint64(23, 1n, false);
      exVal.set(hexToU8(chunkHex), 31);
      exDv.setUint32(31 + 36, 8, false);
      return wrapLfso(exVal);
    };
    const tagFull = (b: Uint8Array): Uint8Array => {
      const out = new Uint8Array(1 + b.length);
      out[0] = 0;
      out.set(b, 1);
      return out;
    };
    const tagCopyDelta = (baseIdHex: string, baseCanon: Uint8Array): Uint8Array => {
      const rec = new Uint8Array(41 + 9);
      rec[0] = 1;
      rec.set(hexToU8(baseIdHex), 1);
      const dv = new DataView(rec.buffer);
      dv.setUint32(33, baseCanon.length, true);
      dv.setUint32(37, 1, true);
      rec[41] = 0;
      dv.setUint32(42, 0, true);
      dv.setUint32(46, baseCanon.length, true);
      return rec;
    };
    const buildMultiGroupOrdinaryPack = (groups: Uint8Array[]): { packBytes: Uint8Array; dirB64: string } => {
      const framed = groups.map((rec) => {
        const g = new Uint8Array(8 + rec.length);
        const dv = new DataView(g.buffer);
        dv.setUint32(0, 1, true);
        dv.setUint32(4, rec.length, true);
        g.set(rec, 8);
        return g;
      });
      const dirLen = 24 + 16 * framed.length;
      const totalLen = dirLen + framed.reduce((a, b) => a + b.length, 0);
      const packBytes = new Uint8Array(totalLen);
      packBytes.set([0x4c, 0x46, 0x50, 0x41, 0x43, 0x4b, 0x00, 0x00], 0);
      const dv = new DataView(packBytes.buffer);
      dv.setUint32(8, 24, true);
      dv.setUint32(12, framed.length, true);
      dv.setUint32(16, totalLen, true);
      dv.setUint32(20, 0, true);
      let off = dirLen;
      for (let i = 0; i < framed.length; i++) {
        const e = 24 + 16 * i;
        dv.setUint32(e, off, true);
        dv.setUint32(e + 4, framed[i].length, true);
        dv.setUint32(e + 8, framed[i].length, true);
        dv.setUint32(e + 12, 0, true);
        packBytes.set(framed[i], off);
        off += framed[i].length;
      }
      return { packBytes, dirB64: bytesToB64(packBytes.subarray(0, dirLen)) };
    };

    // Create 17 packs:
    // - Pack 1..15: 15 distinct large multi-group packs (~80 KiB padding in unused group 0, target record in group 1)
    //   where Packs 13..15 are delta records ALL sharing the same base object in Pack 17!
    // - Pack 16: 2 needed groups (group 0 and group 1, adjacent) -> must coalesce into 1 single R2 range GET!
    // - Pack 17: shared delta base object for Packs 13..15 -> fetched in Wave 1 with 1 batched SQLite query!
    await apiRequest(storeKey, "/v1/reserve", { body: { packs: 17 } });
    const paddingGroup = tagFull(new Uint8Array(70_000).fill(0x55));
    const sharedBaseId = makeIdHex(12_900);
    const sharedBaseChildChunk = makeIdHex(12_999);
    const sharedBaseCanon = makeExtentLeaf(sharedBaseChildChunk);

    const packsPayload = [];
    const objectsPayload = [];
    const queuedRootIds: string[] = [];

    // Publish Pack 17 (shared base) first so Packs 13..15 can reference it
    const p17 = buildMultiGroupOrdinaryPack([paddingGroup, tagFull(sharedBaseCanon)]);
    const d17 = makeIdHex(12_017);
    await env.PACKS_BUCKET.put(`gc-par/packs/${d17}`, p17.packBytes);
    packsPayload.push({
      pack_id: 17,
      domain: 0,
      digest: d17,
      length: p17.packBytes.length,
      directory_b64: p17.dirB64,
    });
    objectsPayload.push({
      object_id: sharedBaseId,
      role: 3,
      canonical_length: sharedBaseCanon.length,
      pack_id: 17,
      group_number: 1,
      record_number: 0,
      base: null,
    });

    for (let i = 1; i <= 15; i++) {
      const objId = makeIdHex(12_100 + i);
      const isSharedDelta = i >= 13;
      const rec = isSharedDelta
        ? tagCopyDelta(sharedBaseId, sharedBaseCanon)
        : tagFull(makeExtentLeaf(makeIdHex(12_500 + i)));
      const p = buildMultiGroupOrdinaryPack([paddingGroup, rec]);
      const d = makeIdHex(12_000 + i);
      await env.PACKS_BUCKET.put(`gc-par/packs/${d}`, p.packBytes);
      packsPayload.push({
        pack_id: i,
        domain: 0,
        digest: d,
        length: p.packBytes.length,
        directory_b64: p.dirB64,
      });
      objectsPayload.push({
        object_id: objId,
        role: 3,
        canonical_length: sharedBaseCanon.length,
        pack_id: i,
        group_number: 1,
        record_number: 0,
        base: isSharedDelta ? sharedBaseId : null,
      });
      queuedRootIds.push(objId);
    }

    // Pack 16 has TWO queued objects in adjacent group 0 and group 1 (plus 70 KiB unused group 2)
    const obj16a = makeIdHex(12_201);
    const obj16b = makeIdHex(12_202);
    const p16 = buildMultiGroupOrdinaryPack([
      tagFull(makeExtentLeaf(makeIdHex(12_601))),
      tagFull(makeExtentLeaf(makeIdHex(12_602))),
      paddingGroup,
    ]);
    const d16 = makeIdHex(12_016);
    await env.PACKS_BUCKET.put(`gc-par/packs/${d16}`, p16.packBytes);
    packsPayload.push({
      pack_id: 16,
      domain: 0,
      digest: d16,
      length: p16.packBytes.length,
      directory_b64: p16.dirB64,
    });
    objectsPayload.push(
      {
        object_id: obj16a,
        role: 3,
        canonical_length: sharedBaseCanon.length,
        pack_id: 16,
        group_number: 0,
        record_number: 0,
        base: null,
      },
      {
        object_id: obj16b,
        role: 3,
        canonical_length: sharedBaseCanon.length,
        pack_id: 16,
        group_number: 1,
        record_number: 0,
        base: null,
      },
    );
    queuedRootIds.push(obj16a, obj16b);

    const pub = await apiRequest(storeKey, "/v1/publish", {
      body: { packs: packsPayload, objects: objectsPayload },
    });
    expect(pub.status).toBe(200);

    const stats = await runInDurableObject(stub, async (_instance, state) => {
      const sql = state.storage.sql;
      for (const hexId of queuedRootIds) {
        sql.exec(
          "INSERT INTO gc_mark_queue (object_id, state) VALUES (?, 0)",
          toSqlBlob(hexToBytes(hexId)),
        );
      }

      let inFlight = 0;
      let maxConcurrentGets = 0;
      let totalGets = 0;
      let totalRangeBytesRequested = 0;
      const getKeys: string[] = [];

      const delayedBucket = new Proxy(env.PACKS_BUCKET, {
        get(target, prop, receiver) {
          if (prop === "get") {
            return async (key: string, options?: R2GetOptions) => {
              totalGets += 1;
              getKeys.push(key);
              if (options?.range && "length" in options.range && options.range.length !== undefined) {
                totalRangeBytesRequested += options.range.length;
              } else {
                totalRangeBytesRequested += 70_000;
              }
              inFlight += 1;
              if (inFlight > maxConcurrentGets) {
                maxConcurrentGets = inFlight;
              }
              try {
                await new Promise((resolve) => setTimeout(resolve, 40));
                return await target.get(key, options);
              } finally {
                inFlight -= 1;
              }
            };
          }
          const val = Reflect.get(target, prop, receiver);
          return typeof val === "function" ? val.bind(target) : val;
        },
      });

      const origExec = sql.exec.bind(sql);
      let locationSqlQueries = 0;
      (sql as unknown as { exec: typeof sql.exec }).exec = ((
        query: string,
        ...params: SqlStorageValue[]
      ) => {
        if (query.includes("FROM object_location o")) {
          locationSqlQueries += 1;
        }
        return origExec(query, ...params);
      }) as typeof sql.exec;

      const t0 = performance.now();
      let more: boolean;
      try {
        // Tick 1: Wave 0 fetches Packs 1..16 (16 concurrent R2 GETs, hitting MAX_R2_FETCHES_PER_TICK=16);
        // items 13..15 need Pack 17 at depth 1 so they defer cleanly to Tick 2!
        more = await markObjectsBatch(state, delayedBucket, "gc-par/");
        const tick1ElapsedMs = performance.now() - t0;
        const tick1MaxConcurrency = maxConcurrentGets;
        const tick1Gets = totalGets;

        // Tick 2 finishes the 3 shared-base delta objects (fetching Pack 17 once + 1 batched base query!)
        const more2 = await markObjectsBatch(state, delayedBucket, "gc-par/");
        const discoveredSharedChild = origExec<{ cnt: number }>(
          "SELECT COUNT(*) AS cnt FROM gc_mark_queue WHERE object_id = ?",
          toSqlBlob(hexToBytes(sharedBaseChildChunk)),
        ).one().cnt;

        return {
          more,
          more2,
          tick1ElapsedMs,
          tick1MaxConcurrency,
          tick1Gets,
          totalGets,
          totalRangeBytesRequested,
          pack16Fetches: getKeys.filter((k) => k.endsWith(d16)).length,
          pack17Fetches: getKeys.filter((k) => k.endsWith(d17)).length,
          locationSqlQueries,
          discoveredSharedChild,
        };
      } finally {
        (sql as unknown as { exec: typeof sql.exec }).exec = origExec;
      }
    });

    // All 16 Wave-0 R2 GETs executed concurrently in Promise.all (16 * 40ms serial = 640ms vs ~45-140ms parallel!)
    expect(stats.tick1Gets).toBe(16);
    expect(stats.tick1MaxConcurrency).toBe(16);
    expect(stats.tick1ElapsedMs).toBeLessThan(220);
    // Pack 16's 2 adjacent groups coalesced into ONE single R2 range GET!
    expect(stats.pack16Fetches).toBe(1);
    // Shared delta base Pack 17 was fetched ONCE across all 3 delta objects!
    expect(stats.pack17Fetches).toBe(1);
    // Range requests skipped the 17 x 70 KiB (~1.19 MB) padding groups, downloading < 5 KiB total!
    expect(stats.totalRangeBytesRequested).toBeLessThan(5_000);
    // Only 3 object_location SQL queries total across both ticks (1 batch query in Tick 1 + 1 batch + 1 shared base query in Tick 2)
    expect(stats.locationSqlQueries).toBeLessThanOrEqual(4);
    expect(stats.discoveredSharedChild).toBe(1);
  });

  it("batches R2 bucket.delete(string[]) in sweep_packs (200/batch) and sweep_orphans (250/batch)", async () => {
    const storeKey = "perf-gc-batched-delete";
    await initStore(storeKey, makeHex(0xc6, 32), "gc-batch-del/");
    const stub = env.STORE_DO.get(env.STORE_DO.idFromName(storeKey));

    // Reserve 222 packs:
    // - Pack 1: LIVE pack with sharedLiveDigest
    // - Pack 2: DEAD pack sharing sharedLiveDigest (must NOT delete sharedLiveDigest!)
    // - Pack 3 & Pack 4: TWO DEAD packs sharing sharedDeadDigest (MUST delete sharedDeadDigest once!)
    // - Packs 5..222: 218 distinct DEAD packs
    // Plus 210 aged R2 orphan keys!
    const uniqueDigest = (ns: number, idx: number): string => {
      const b = new Uint8Array(32);
      const dv = new DataView(b.buffer);
      dv.setUint32(0, ns, false);
      dv.setUint32(4, idx, false);
      for (let k = 8; k < 32; k++) {
        b[k] = ((ns * 97 + idx * 31 + k * 13) ^ (idx >> 8)) & 0xff;
      }
      return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
    };

    const TOTAL_PACKS = 222;
    await apiRequest(storeKey, "/v1/reserve", { body: { packs: TOTAL_PACKS } });

    const sharedLiveDigest = uniqueDigest(15, 1);
    const sharedDeadDigest = uniqueDigest(15, 2);
    const liveObjId = uniqueDigest(15, 999);

    await env.PACKS_BUCKET.put(`gc-batch-del/packs/${sharedLiveDigest}`, new Uint8Array(32).fill(1));
    await env.PACKS_BUCKET.put(`gc-batch-del/packs/${sharedDeadDigest}`, new Uint8Array(32).fill(2));

    const packs = [
      { pack_id: 1, domain: 0, digest: sharedLiveDigest, length: 64, directory_b64: makePackDirectoryB64(0, 64, 1) },
      { pack_id: 2, domain: 0, digest: sharedLiveDigest, length: 64, directory_b64: makePackDirectoryB64(0, 64, 1) },
      { pack_id: 3, domain: 0, digest: sharedDeadDigest, length: 64, directory_b64: makePackDirectoryB64(0, 64, 1) },
      { pack_id: 4, domain: 0, digest: sharedDeadDigest, length: 64, directory_b64: makePackDirectoryB64(0, 64, 1) },
    ];
    for (let id = 5; id <= TOTAL_PACKS; id++) {
      const d = uniqueDigest(15, 100 + id);
      await env.PACKS_BUCKET.put(`gc-batch-del/packs/${d}`, new Uint8Array(32).fill(id & 0xff));
      packs.push({
        pack_id: id,
        domain: 0,
        digest: d,
        length: 64,
        directory_b64: makePackDirectoryB64(0, 64, 1),
      });
    }
    const pub = await apiRequest(storeKey, "/v1/publish", {
      body: {
        packs,
        objects: [
          {
            object_id: liveObjId,
            role: 1,
            canonical_length: 32,
            pack_id: 1,
            group_number: 0,
            record_number: 0,
          },
        ],
      },
    });
    expect(pub.status).toBe(200);

    await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "initialize_layerstack",
        stack: makeTaggedHex(0x31, 95, 17),
        name: "batch-del-proj",
        scope: uniqueDigest(15, 801),
        profile: uniqueDigest(15, 802),
        genesis_root: liveObjId,
        logical: 0,
      },
    });

    const ORPHANS = 210;
    for (let i = 0; i < ORPHANS; i++) {
      const od = uniqueDigest(16, i);
      await env.PACKS_BUCKET.put(`gc-batch-del/packs/${od}`, new Uint8Array(32).fill(9));
    }

    await new Promise((resolve) => setTimeout(resolve, 25));

    const deleteBatches = await runInDurableObject(stub, async (_instance, state) => {
      const batches: number[] = [];
      const spyBucket = new Proxy(env.PACKS_BUCKET, {
        get(target, prop, receiver) {
          if (prop === "delete") {
            return async (keys: string | string[]) => {
              batches.push(Array.isArray(keys) ? keys.length : 1);
              return target.delete(keys);
            };
          }
          const val = Reflect.get(target, prop, receiver);
          return typeof val === "function" ? val.bind(target) : val;
        },
      });

      const now = Date.now() + 50;
      await startGcRun(state, { grace_ms: 0 }, 0, now);
      for (let step = 0; step < 15; step++) {
        await runGcAlarmStep(state, spyBucket, 0, now + 10);
        const st = state.storage.sql
          .exec<{ state: string }>("SELECT state FROM gc_run WHERE id = 1")
          .one().state;
        if (st === "idle") {
          break;
        }
      }
      return batches;
    });

    const status = await apiRequest(storeKey, "/v1/gc/status", { method: "GET" });
    expect(status.json.state).toBe("idle");
    // 221 dead packs (packs 2..222) and 210 orphans swept!
    expect(status.json.swept_packs).toBe(221);
    expect(status.json.orphan_swept).toBe(210);
    // 429 distinct R2 keys deleted in ONLY 3 batched bucket.delete(string[]) calls (vs 429 serial deletes!)
    expect(deleteBatches.length).toBeLessThanOrEqual(4);
    expect(Math.max(...deleteBatches)).toBeGreaterThanOrEqual(198);
    expect(deleteBatches.reduce((a, b) => a + b, 0)).toBe(1 + 218 + 210);
    // Live shared-digest R2 object survived; two-dead-packs shared-digest R2 object was deleted!
    expect(await env.PACKS_BUCKET.get(`gc-batch-del/packs/${sharedLiveDigest}`)).not.toBeNull();
    expect(await env.PACKS_BUCKET.get(`gc-batch-del/packs/${sharedDeadDigest}`)).toBeNull();
  });

  it("streams overflow snapshots past maxSyncCaptureBytes (1024 B) in O(1) pages matching full-capture .ndjson.gz and .lfsnap byte-for-byte", async () => {
    const storeKey = "perf-snapshot-bounded-overflow";
    await initStore(storeKey, makeHex(0xe5, 32), "snap-overflow/");
    const stub = env.STORE_DO.get(env.STORE_DO.idFromName(storeKey));

    const uniqueId = (ns: number, idx: number): string => {
      const b = new Uint8Array(32);
      const dv = new DataView(b.buffer);
      dv.setUint32(0, ns, false);
      dv.setUint32(4, idx, false);
      return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
    };

    // Populate >2 pages of object_location rows (540 rows across 3 256-row pages) plus inode_value_blocks & history
    await apiRequest(storeKey, "/v1/reserve", { body: { packs: 2, ordinals: 800 } });
    const pub = await apiRequest(storeKey, "/v1/publish", {
      body: {
        packs: [
          {
            pack_id: 1,
            domain: 0,
            digest: uniqueId(301, 1),
            length: 256,
            directory_b64: makePackDirectoryB64(0, 256, 1),
          },
          {
            pack_id: 2,
            domain: 1,
            digest: uniqueId(301, 2),
            length: 512,
            directory_b64: makePackDirectoryB64(1, 512, 1),
          },
        ],
        objects: Array.from({ length: 540 }, (_, i) => ({
          object_id: uniqueId(300, i),
          role: 1,
          canonical_length: 64 + i,
          pack_id: (i % 2) + 1,
          group_number: 0,
          record_number: i,
        })),
        inode_values: Array.from({ length: 12 }, (_, i) => ({
          first_ordinal: 1 + i * 10,
          last_ordinal: 4 + i * 10,
          body_b64: bytesToB64(new Uint8Array(24).fill((0x30 + i) & 0xff)),
        })),
        signatures: [],
      },
    });
    expect(pub.status).toBe(200);

    const cmp = await runInDurableObject(stub, async (_instance, state) => {
      const memObjectsFull = new Map<string, Uint8Array>();
      const memObjectsSpill = new Map<string, Uint8Array>();
      const makeMemBucket = (
        store: Map<string, Uint8Array>,
        onPut?: () => void,
      ): R2Bucket =>
        new Proxy(env.PACKS_BUCKET, {
          get(target, prop, receiver) {
            if (prop === "put") {
              return async (key: string, value: ArrayBuffer | ArrayBufferView | ReadableStream) => {
                onPut?.();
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
                store.set(key, bytes);
                return null;
              };
            }
            const val = Reflect.get(target, prop, receiver);
            return typeof val === "function" ? val.bind(target) : val;
          },
        });

      let fullCallbackBeforePut = false;
      let fullPuts = 0;
      const snapFull = await createSnapshot(
        state,
        makeMemBucket(memObjectsFull, () => {
          fullPuts += 1;
        }),
        false,
        () => {
          fullCallbackBeforePut = fullPuts === 0;
        },
        8 * 1024 * 1024,
      );

      let spillCallbackFired = false;
      let spillCallbackBeforeFinalPuts = false;
      let spillPuts = 0;
      const snapSpill = await createSnapshot(
        state,
        makeMemBucket(memObjectsSpill, () => {
          spillPuts += 1;
        }),
        false,
        () => {
          spillCallbackFired = true;
          spillCallbackBeforeFinalPuts = spillPuts === 0;
        },
        1024,
      );

      const gunzipText = async (gz: Uint8Array): Promise<string> =>
        await new Response(
          new Blob([gz]).stream().pipeThrough(new DecompressionStream("gzip")),
        ).text();

      const fullNdjson = await gunzipText(memObjectsFull.get(snapFull.snapshot_key)!);
      const spillNdjson = await gunzipText(memObjectsSpill.get(snapSpill.snapshot_key)!);
      const fullBin = memObjectsFull.get(snapFull.bin_snapshot_key)!;
      const spillBin = memObjectsSpill.get(snapSpill.bin_snapshot_key)!;

      let binExactMatch = fullBin.byteLength === spillBin.byteLength;
      if (binExactMatch) {
        for (let i = 0; i < fullBin.byteLength; i++) {
          if (fullBin[i] !== spillBin[i]) {
            binExactMatch = false;
            break;
          }
        }
      }

      return {
        fullCallbackBeforePut,
        spillCallbackFired,
        spillCallbackBeforeFinalPuts,
        fullRows: snapFull.row_count,
        spillRows: snapSpill.row_count,
        ndjsonExactMatch: fullNdjson === spillNdjson,
        ndjsonLines: spillNdjson.trim().split("\n").length,
        binExactMatch,
        binByteLen: spillBin.byteLength,
      };
    });

    expect(cmp.fullCallbackBeforePut).toBe(true);
    expect(cmp.spillCallbackFired).toBe(true);
    expect(cmp.spillCallbackBeforeFinalPuts).toBe(true);
    expect(cmp.spillRows).toBe(cmp.fullRows);
    expect(cmp.spillRows).toBeGreaterThan(550);
    expect(cmp.ndjsonExactMatch).toBe(true);
    expect(cmp.ndjsonLines).toBe(cmp.fullRows + 2);
    expect(cmp.binExactMatch).toBe(true);
    expect(cmp.binByteLen).toBeGreaterThan(20_000);
  });
});
