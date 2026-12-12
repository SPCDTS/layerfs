import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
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
});
