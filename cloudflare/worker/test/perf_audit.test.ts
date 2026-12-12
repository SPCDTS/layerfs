import { env, runInDurableObject } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { initStore, makeHex } from "./helpers";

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
      } else {
        expect(joined, `Full table SCAN in ${p.name}: ${joined}`).not.toMatch(/\bSCAN\b/);
      }
    }
  });
});
