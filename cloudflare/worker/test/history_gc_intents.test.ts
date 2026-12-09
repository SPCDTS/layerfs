import { describe, expect, it } from "vitest";
import {
  apiRequest,
  initStore,
  makeHex,
  makeIdHex,
  makePackDirectoryB64,
  makeTaggedHex,
} from "./helpers";

describe("LayerfsStoreDO gc intents, path/stack removals, merge_into_branch & rollback", () => {
  it("runs gc_register, gc_register_mount, gc_liveness, conflict refusal, reconcile, path/branch/stack removal", async () => {
    const storeKey = "store-gc-intents";
    await initStore(storeKey, makeHex(0x66, 16));

    const stackId = makeTaggedHex(0x31, 41, 17);
    const branchMain = makeTaggedHex(0x11, 42, 17);
    const branchTemp = makeTaggedHex(0x11, 43, 17);
    const genesisRoot = makeIdHex(700);
    const scope = makeIdHex(701);
    const profile = makeIdHex(702);

    const initStack = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "initialize_layerstack",
        stack: stackId,
        name: "intents-proj",
        scope,
        profile,
        genesis_root: genesisRoot,
        logical: 0,
      },
    });
    expect(initStack.status).toBe(200);
    const genesisId = (initStack.json.result as { stack: { head_layer: string } }).stack.head_layer;

    await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "fork",
        stack: stackId,
        branch: branchMain,
        name: "main",
        source: { kind: "layer", layer: genesisId },
      },
    });
    await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "fork",
        stack: stackId,
        branch: branchTemp,
        name: "temp",
        source: { kind: "layer", layer: genesisId },
      },
    });

    // Commit on branchTemp, then merge_into_branch (fast-forward node) into branchMain
    const rootT = makeIdHex(710);
    const commitT = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "commit_branch",
        branch: branchTemp,
        expected_head: null,
        expected_base: genesisId,
        expected_root: genesisRoot,
        candidate_root: rootT,
        profile,
        scope,
        meta: { via: 1, message: "temp commit", logical: 32, attempt: makeIdHex(711, 16) },
      },
    });
    expect(commitT.status).toBe(200);
    const commitTId = (commitT.json.result as { commit: { commit_id: string } }).commit.commit_id;

    const mergeInto = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "merge_into_branch",
        stack: stackId,
        branch: branchMain,
        name: "main",
        sides: [
          { kind: "branch", branch: branchMain, node: genesisId },
          { kind: "branch", branch: branchTemp, node: commitTId },
        ],
        head: { kind: "node", node: commitTId },
      },
    });
    expect(mergeInto.status).toBe(200);

    // Promote branchMain commit using add_layer_with_root
    const preparedRoot = makeIdHex(712);
    const addWithRoot = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "add_layer_with_root",
        stack: stackId,
        branch: branchMain,
        commit: commitTId,
        expected_stack_head: genesisId,
        expected_branch_base: genesisId,
        prepared_root: preparedRoot,
      },
    });
    expect(addWithRoot.status).toBe(200);
    const layer1Id = (addWithRoot.json.result as { layer: { id: string } }).layer.id;

    // Register a mount intent & verify gc_remove_branch refuses due to live mount conflict
    const opMount = makeIdHex(801, 16);
    const regMount = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "gc_register_mount",
        stack: stackId,
        node: commitTId,
        intent: {
          op_id: opMount,
          kind: "mount",
          scope_kind: "branch",
          scope_id: branchTemp,
          project_id: stackId,
          project: "intents-proj",
          branch: "temp",
          machine: "host-a",
          machine_incarnation: "p1:host.a:100:n1",
        },
        place_view: { machines: { "host-a": "p1:host.a:100:n1" } },
      },
    });
    expect(regMount.status).toBe(200);

    const opRemoveBranch = makeIdHex(802, 16);
    const blockedRemove = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "gc_remove_branch",
        branch: branchTemp,
        removed_ms: Date.now(),
        intent: {
          op_id: opRemoveBranch,
          kind: "removal",
          scope_kind: "branch",
          scope_id: branchTemp,
          project_id: stackId,
          project: "intents-proj",
          branch: "temp",
        },
        place_view: { machines: { "host-a": "p1:host.a:100:n1" } },
      },
    });
    expect(blockedRemove.status).toBe(409);

    // Evaluate liveness & mark uncertain & reconcile machine after incarnation rotates -> uncertain on shared store
    const liveness = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "gc_liveness",
        intents: [
          {
            op_id: opMount,
            kind: "mount",
            scope_kind: "branch",
            scope_id: branchTemp,
            machine: "host-a",
            machine_incarnation: "p1:host.a:100:n1",
          },
        ],
        place_view: { machines: { "host-a": "p1:host.a:200:n2" } },
      },
    });
    expect(liveness.status).toBe(200);
    expect((liveness.json.result as { verdicts: string[] }).verdicts[0]).toBe("uncertain");

    const markUnc = await apiRequest(storeKey, "/v1/history/op", {
      body: { op: "gc_mark_uncertain", op_id: opMount },
    });
    expect(markUnc.status).toBe(200);

    const reconcile = await apiRequest(storeKey, "/v1/history/op", {
      body: { op: "gc_reconcile_machine", machine: "host-a", incarnation: "p1:host.a:200:n2" },
    });
    expect(reconcile.status).toBe(200);

    // Release done & plain release on separate intent
    const opInit = makeIdHex(803, 16);
    await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "gc_register",
        intent: {
          op_id: opInit,
          kind: "init",
          scope_kind: "project",
          scope_id: stackId,
          project_id: stackId,
          project: "intents-proj",
        },
      },
    });
    const relDone = await apiRequest(storeKey, "/v1/history/op", {
      body: { op: "gc_release_done", op_id: opInit, evidence: "completed-cleanly" },
    });
    expect(relDone.status).toBe(200);
    const rel = await apiRequest(storeKey, "/v1/history/op", {
      body: { op: "gc_release", op_id: opMount },
    });
    expect(rel.status).toBe(200);

    // Now gc_remove_branch succeeds
    const okRemoveBranch = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "gc_remove_branch",
        branch: branchTemp,
        removed_ms: Date.now(),
        intent: {
          op_id: opRemoveBranch,
          kind: "removal",
          scope_kind: "branch",
          scope_id: branchTemp,
          project_id: stackId,
          project: "intents-proj",
          branch: "temp",
        },
      },
    });
    expect(okRemoveBranch.status).toBe(200);

    // Path removals + remove_unreachable + gc_delete_stack
    const remPath = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "remove_path",
        stack: stackId,
        path: "/tmp/secret.txt",
        removed_ms: Date.now(),
      },
    });
    expect(remPath.status).toBe(200);

    const markPath = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "mark_path_removed",
        stack: stackId,
        path: "/tmp/other.txt",
        frontier_serial: 10,
        removed_ms: Date.now(),
      },
    });
    expect(markPath.status).toBe(200);

    const gcRemPath = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "gc_remove_path",
        request: { stack: stackId, path: "/tmp/third.txt", removed_ms: Date.now() },
        checked: [layer1Id, commitTId],
        intent: {
          op_id: makeIdHex(804, 16),
          kind: "removal",
          scope_kind: "project",
          scope_id: stackId,
          project_id: stackId,
          project: "intents-proj",
        },
      },
    });
    expect(gcRemPath.status).toBe(200);

    const dryUnreach = await apiRequest(storeKey, "/v1/history/op", {
      body: { op: "remove_unreachable", stack: stackId, dry_run: true },
    });
    expect(dryUnreach.status).toBe(200);

    const delStack = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "gc_delete_stack",
        stack: stackId,
        deleted_ms: Date.now(),
        intent: {
          op_id: makeIdHex(805, 16),
          kind: "removal",
          scope_kind: "project",
          scope_id: stackId,
          project_id: stackId,
          project: "intents-proj",
        },
      },
    });
    expect(delStack.status).toBe(200);
  });

  it("rolls back fused commit cleanly on tail lost object or incarnation mismatch", async () => {
    const storeKey = "store-fused-rollback";
    await initStore(storeKey, makeHex(0x77, 16));

    const stackId = makeTaggedHex(0x31, 51, 17);
    const branchId = makeTaggedHex(0x11, 52, 17);
    const genesisRoot = makeIdHex(910);
    const scope = makeIdHex(911);
    const profile = makeIdHex(912);

    const initStack = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "initialize_layerstack",
        stack: stackId,
        name: "rollback-proj",
        scope,
        profile,
        genesis_root: genesisRoot,
        logical: 0,
      },
    });
    const baseLayerId = (initStack.json.result as { stack: { head_layer: string } }).stack.head_layer;
    await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "fork",
        stack: stackId,
        branch: branchId,
        name: "main",
        source: { kind: "layer", layer: baseLayerId },
      },
    });

    // Stale incarnation refused with 409 stale_store
    const stale = await apiRequest(storeKey, "/v1/commit/fused", {
      body: {
        catalog_incarnation: 99,
        branch: branchId,
        expected_head: null,
        expected_base: baseLayerId,
        expected_root: genesisRoot,
        candidate_root: makeIdHex(920),
        profile,
        scope,
        meta: { via: 1, attempt: makeIdHex(921, 16) },
      },
    });
    expect(stale.status).toBe(409);
    expect(stale.json.outcome).toBe("stale_store");

    // Pre-publish existingObj so fused commit tail experiences a lost object & rolls back
    const existingObj = makeIdHex(922);
    await apiRequest(storeKey, "/v1/reserve", { body: { packs: 2 } });
    await apiRequest(storeKey, "/v1/publish", {
      body: {
        packs: [
          {
            pack_id: 1,
            domain: 0,
            digest: makeIdHex(930),
            length: 128,
            directory_b64: makePackDirectoryB64(0, 128, 1),
          },
        ],
        objects: [
          {
            object_id: existingObj,
            role: 1,
            canonical_length: 64,
            pack_id: 1,
            group_number: 0,
            record_number: 0,
            base: null,
          },
        ],
      },
    });

    const attemptRollback = makeIdHex(923, 16);
    const lostFused = await apiRequest(storeKey, "/v1/commit/fused", {
      body: {
        catalog_incarnation: 1,
        branch: branchId,
        expected_head: null,
        expected_base: baseLayerId,
        expected_root: genesisRoot,
        candidate_root: makeIdHex(924),
        profile,
        scope,
        tail: {
          packs: [
            {
              pack_id: 2,
              domain: 0,
              digest: makeIdHex(931),
              length: 128,
              directory_b64: makePackDirectoryB64(0, 128, 1),
            },
          ],
          objects: [
            {
              object_id: existingObj,
              role: 1,
              canonical_length: 64,
              pack_id: 2,
              group_number: 0,
              record_number: 0,
              base: null,
            },
          ],
        },
        meta: { via: 1, attempt: attemptRollback },
      },
    });
    expect(lostFused.status).toBe(409);
    expect(lostFused.json.outcome).toBe("race");

    // Verify commit was rolled back (attempt was NOT persisted)
    const lookup = await apiRequest(storeKey, `/v1/commit/by-attempt?attempt=${attemptRollback}`, {
      method: "GET",
    });
    expect(lookup.status).toBe(200);
    expect(lookup.json.found).toBe(false);
  });
});
