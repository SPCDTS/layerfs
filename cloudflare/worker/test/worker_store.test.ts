import { describe, expect, it } from "vitest";
import { decodeAncestors } from "../src/ancestors";
import { b64ToBytes, bytesToHex } from "../src/types";
import {
  apiRequest,
  bytesToB64,
  initStore,
  makeHex,
  makeIdHex,
  makePackDirectoryB64,
  makeTaggedHex,
} from "./helpers";

describe("LayerfsStoreDO auth, routing, init/open, publish & fused commit", () => {
  it("enforces bearer auth and route parsing", async () => {
    const noAuth = await apiRequest("store-auth-1", "/v1/health", {
      method: "GET",
      token: null,
    });
    expect(noAuth.status).toBe(401);

    const badAuth = await apiRequest("store-auth-1", "/v1/health", {
      method: "GET",
      token: "wrong-token",
    });
    expect(badAuth.status).toBe(401);

    const headerHealth = await apiRequest("store-auth-1", "/v1/health", {
      method: "GET",
      useHeaderRouting: true,
    });
    expect(headerHealth.status).toBe(200);
    expect(headerHealth.json.ok).toBe(true);
    expect(typeof headerHealth.json.server_version).toBe("string");
  });

  it("handles uninitialized open 404, init 409 re-init, and open mismatch guards", async () => {
    const storeKey = "store-init-open";
    const bindingKey = makeHex(0xab, 32);

    const preOpen = await apiRequest(storeKey, "/v1/open", {
      body: { binding_key: bindingKey },
    });
    expect(preOpen.status).toBe(404);
    expect(preOpen.json.uninitialized).toBe(true);

    const preDiscover = await apiRequest(storeKey, "/v1/open", {
      body: { discover: true },
    });
    expect(preDiscover.status).toBe(404);
    expect(preDiscover.json.uninitialized).toBe(true);

    const initialized = await initStore(storeKey, bindingKey, "tenant-a/repo-1");
    expect(initialized.ok).toBe(true);
    expect(initialized.r2_prefix).toBe("tenant-a/repo-1/");

    const reinit = await apiRequest(storeKey, "/v1/init", {
      body: { binding_key: bindingKey, r2_prefix: "tenant-a/repo-1" },
    });
    expect(reinit.status).toBe(409);

    const openOk = await apiRequest(storeKey, "/v1/open", {
      body: {
        binding_key: bindingKey,
        r2_prefix: "tenant-a/repo-1/",
        schema_version: 1,
        catalog_incarnation: 1,
      },
    });
    expect(openOk.status).toBe(200);
    expect(openOk.json.catalog_id).toBe(initialized.catalog_id);
    expect(openOk.json.binding_key).toBe(bindingKey);

    const openDiscover = await apiRequest(storeKey, "/v1/open", {
      body: {
        discover: true,
        r2_prefix: "tenant-a/repo-1",
        schema_version: 1,
        catalog_incarnation: 1,
      },
    });
    expect(openDiscover.status).toBe(200);
    expect(openDiscover.json.binding_key).toBe(bindingKey);
    expect(openDiscover.json.catalog_id).toBe(initialized.catalog_id);
    expect((openDiscover.json.history_meta as { binding_key: string }).binding_key).toBe(bindingKey);

    const openNoKeyNoDiscover = await apiRequest(storeKey, "/v1/open", {
      body: {},
    });
    expect(openNoKeyNoDiscover.status).toBe(400);

    const openDiscoverBadPrefix = await apiRequest(storeKey, "/v1/open", {
      body: { discover: true, r2_prefix: "wrong-prefix/" },
    });
    expect(openDiscoverBadPrefix.status).toBe(409);

    const badBinding = await apiRequest(storeKey, "/v1/open", {
      body: { binding_key: makeHex(0xcd, 32) },
    });
    expect(badBinding.status).toBe(403);

    const badPrefix = await apiRequest(storeKey, "/v1/open", {
      body: { binding_key: bindingKey, r2_prefix: "tenant-b/repo-1/" },
    });
    expect(badPrefix.status).toBe(409);
  });

  it("chunks >90 SQL params on 105-pack/object publish and derives D1 zigzag ancestors", async () => {
    const storeKey = "store-publish-chunk";
    await initStore(storeKey, makeHex(0x11, 16));

    const reserve = await apiRequest(storeKey, "/v1/reserve", {
      body: { packs: 105, ordinals: 20 },
    });
    expect(reserve.status).toBe(200);
    expect(reserve.json.first_pack_id).toBe(1);
    expect(reserve.json.first_ordinal).toBe(1);

    // Publish 105 packs and 105 objects with a 3-hop delta chain across packs 1 -> 2 -> 3
    const packs = [];
    for (let i = 1; i <= 105; i++) {
      packs.push({
        pack_id: i,
        domain: 0,
        digest: makeIdHex(1000 + i),
        length: 256,
        directory_b64: makePackDirectoryB64(0, 256, 1),
      });
    }
    const obj1 = makeIdHex(1);
    const obj2 = makeIdHex(2);
    const obj3 = makeIdHex(3);
    const objects = [
      {
        object_id: obj1,
        role: 1,
        canonical_length: 100,
        pack_id: 1,
        group_number: 0,
        record_number: 0,
        base: null,
      },
      {
        object_id: obj2,
        role: 1,
        canonical_length: 120,
        pack_id: 2,
        group_number: 1,
        record_number: 2,
        base: obj1,
      },
      {
        object_id: obj3,
        role: 1,
        canonical_length: 140,
        pack_id: 3,
        group_number: 0,
        record_number: 4,
        base: obj2,
      },
    ];
    for (let i = 4; i <= 105; i++) {
      objects.push({
        object_id: makeIdHex(i),
        role: 1,
        canonical_length: 64 + i,
        pack_id: i,
        group_number: 0,
        record_number: 0,
        base: null,
      });
    }

    const pub = await apiRequest(storeKey, "/v1/publish", {
      body: {
        packs,
        objects,
        inode_values: [
          {
            first_ordinal: 1,
            last_ordinal: 10,
            body_b64: bytesToB64(new Uint8Array(16).fill(5)),
          },
        ],
        signatures: [
          {
            slot: 1,
            stamp: 2,
            object_id: obj1,
            signature: makeIdHex(900),
          },
        ],
        release_ordinals: { first: 11, count: 5 },
      },
    });
    expect(pub.status).toBe(200);
    expect(pub.json.lost).toEqual([]);

    // Re-publish obj1 under pack 106 to verify first-wins returns obj1 in lost[]
    const r2 = await apiRequest(storeKey, "/v1/reserve", { body: { packs: 1 } });
    expect(r2.json.first_pack_id).toBe(106);
    const dupPub = await apiRequest(storeKey, "/v1/publish", {
      body: {
        packs: [
          {
            pack_id: 106,
            domain: 0,
            digest: makeIdHex(9999),
            length: 256,
            directory_b64: makePackDirectoryB64(0, 256, 1),
          },
        ],
        objects: [
          {
            object_id: obj1,
            role: 1,
            canonical_length: 100,
            pack_id: 106,
            group_number: 0,
            record_number: 0,
            base: null,
          },
        ],
      },
    });
    expect(dupPub.status).toBe(200);
    expect(dupPub.json.lost).toEqual([obj1]);

    // Check D1 ancestors encoding for obj3 in change_log emitted by pub
    const changeEntries = pub.json.change_entries as Array<{ payload: Record<string, unknown> }>;
    const pubPayload = changeEntries[0].payload as {
      objects: Array<{ object_id: string; ancestors_b64: string | null }>;
    };
    const obj3Entry = pubPayload.objects.find((o) => o.object_id === obj3)!;
    expect(obj3Entry.ancestors_b64).toBeTruthy();
    const decoded = decodeAncestors(3, b64ToBytes(obj3Entry.ancestors_b64!));
    expect(decoded).toEqual([
      { packId: 2, groupNumber: 1, recordNumber: 2, canonicalLength: 120 },
      { packId: 1, groupNumber: 0, recordNumber: 0, canonicalLength: 100 },
    ]);
  });

  it("enforces publish lane hold/pass, 1-RTT fused commit, and strict duplicate attempt refusal", async () => {
    const storeKey = "store-fused-commit";
    await initStore(storeKey, makeHex(0x22, 16));

    const stackId = makeTaggedHex(0x31, 1, 17);
    const branchId = makeTaggedHex(0x11, 2, 17);
    const genesisRoot = makeIdHex(10);
    const scope = makeIdHex(20);
    const profile = makeIdHex(30);

    const initStack = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "initialize_layerstack",
        stack: stackId,
        name: "proj-alpha",
        scope,
        profile,
        genesis_root: genesisRoot,
        logical: 0,
      },
    });
    expect(initStack.status).toBe(200);
    const stackRes = initStack.json.result as { stack: { head_layer: string } };
    const baseLayerId = stackRes.stack.head_layer;

    const fork = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "fork",
        stack: stackId,
        branch: branchId,
        name: "main",
        source: { kind: "layer", layer: baseLayerId },
      },
    });
    expect(fork.status).toBe(200);

    // Hold lane with probe verifying unmoved=true
    const hold1 = await apiRequest(storeKey, "/v1/lane/hold", {
      body: {
        holder_nonce: "aabbccdd",
        ttl_ms: 60000,
        probe: {
          branch_id: branchId,
          expected_base: baseLayerId,
          expected_head: null,
        },
      },
    });
    expect(hold1.status).toBe(200);
    expect(hold1.json.unmoved).toBe(true);
    const laneToken = hold1.json.owner_token as string;

    // Contending hold returns 409 busy
    const holdBusy = await apiRequest(storeKey, "/v1/lane/hold", {
      body: { holder_nonce: "11223344" },
    });
    expect(holdBusy.status).toBe(409);

    // Publish without lane token fails while held
    const blockedPub = await apiRequest(storeKey, "/v1/publish", {
      body: { packs: [], objects: [] },
    });
    expect(blockedPub.status).toBe(409);

    const reserve = await apiRequest(storeKey, "/v1/reserve", { body: { packs: 1 } });
    const packId = reserve.json.first_pack_id as number;
    const root1 = makeIdHex(50);
    const attempt1 = makeIdHex(77, 16);

    const fused = await apiRequest(storeKey, "/v1/commit/fused", {
      body: {
        catalog_incarnation: 1,
        lane_token: laneToken,
        branch: branchId,
        expected_head: null,
        expected_base: baseLayerId,
        expected_root: genesisRoot,
        candidate_root: root1,
        profile,
        scope,
        tail: {
          packs: [
            {
              pack_id: packId,
              domain: 0,
              digest: makeIdHex(555),
              length: 256,
              directory_b64: makePackDirectoryB64(0, 256, 1),
            },
          ],
          objects: [
            {
              object_id: root1,
              role: 1,
              canonical_length: 96,
              pack_id: packId,
              group_number: 0,
              record_number: 0,
              base: null,
            },
          ],
        },
        binding_hint_blocks: [
          { grp: 0, body_b64: bytesToB64(new Uint8Array(16).fill(7)) },
        ],
        meta: {
          via: 1,
          message: "initial workspace commit",
          caller: "alice",
          logical: 96,
          new_canonical: 96,
          new_stored: 96,
          new_metadata: 96,
          attempt: attempt1,
        },
      },
    });
    expect(fused.status).toBe(200);
    expect(fused.json.outcome).toBe("committed");
    const commitId = fused.json.commit_id as string;

    // Duplicate attempt MUST refuse with 409 "race" — NEVER replay "committed"
    const dupFused = await apiRequest(storeKey, "/v1/commit/fused", {
      body: {
        catalog_incarnation: 1,
        lane_token: laneToken,
        branch: branchId,
        expected_head: commitId,
        expected_base: baseLayerId,
        expected_root: root1,
        candidate_root: makeIdHex(51),
        profile,
        scope,
        meta: {
          via: 1,
          attempt: attempt1,
        },
      },
    });
    expect(dupFused.status).toBe(409);
    expect(dupFused.json.outcome).toBe("race");
    expect(dupFused.json.reason).toBe("duplicate_attempt");

    // Lookup commit by attempt
    const lookup = await apiRequest(storeKey, `/v1/commit/by-attempt?attempt=${attempt1}`, {
      method: "GET",
    });
    expect(lookup.status).toBe(200);
    expect(lookup.json.found).toBe(true);
    expect((lookup.json.commit as Record<string, unknown>).commit_id).toBe(commitId);

    // Release lane
    const pass = await apiRequest(storeKey, "/v1/lane/pass", {
      body: { owner_token: laneToken },
    });
    expect(pass.status).toBe(200);
    expect(pass.json.released).toBe(true);

    // Verify bytesToHex sanity
    expect(bytesToHex(new Uint8Array([0x0a, 0xff]))).toBe("0aff");
  });

  it("supports atomic fork ensure, concurrent first init, and strict conflict classification", async () => {
    const storeKey = "store-fork-ensure";
    await initStore(storeKey, makeHex(0x33, 16));

    const stackId = makeTaggedHex(0x31, 1, 17);
    const branchId = makeTaggedHex(0x11, 2, 17);
    const otherBranchId = makeTaggedHex(0x11, 3, 17);
    const retiredBranchId = makeTaggedHex(0x11, 4, 17);
    const genesisRoot = makeIdHex(10);

    const initStack = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "initialize_layerstack",
        stack: stackId,
        name: "proj-ensure",
        scope: makeIdHex(20),
        profile: makeIdHex(30),
        genesis_root: genesisRoot,
        logical: 0,
      },
    });
    expect(initStack.status).toBe(200);
    const baseLayerId = (initStack.json.result as { stack: { head_layer: string } }).stack
      .head_layer;

    // Concurrent first init with ensure=true: both succeed with consistent snapshot,
    // exactly one creates (existing=false) and the other observes existing=true.
    const [r1, r2] = await Promise.all([
      apiRequest(storeKey, "/v1/history/op", {
        body: {
          op: "fork",
          stack: stackId,
          branch: branchId,
          name: "main",
          source: { kind: "layer", layer: baseLayerId },
          ensure: true,
        },
      }),
      apiRequest(storeKey, "/v1/history/op", {
        body: {
          op: "fork",
          stack: stackId,
          branch: branchId,
          name: "main",
          source: { kind: "layer", layer: baseLayerId },
          ensure: true,
        },
      }),
    ]);
    expect(r1.status).toBe(200);
    expect(r2.status).toBe(200);
    const res1 = r1.json.result as { existing: boolean; snapshot: { branch: { id: string } } };
    const res2 = r2.json.result as { existing: boolean; snapshot: { branch: { id: string } } };
    const existingFlags = [res1.existing, res2.existing].sort();
    expect(existingFlags).toEqual([false, true]);
    expect(res1.snapshot.branch.id).toBe(branchId);
    expect(res2.snapshot.branch.id).toBe(branchId);
    const seqAfterFirst = (r2.json.seq as number) || (r1.json.seq as number);

    // Subsequent ensure call MUST NOT emit a new change_log seq or create anything.
    const repeat = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "fork",
        stack: stackId,
        branch: branchId,
        name: "main",
        source: { kind: "layer", layer: baseLayerId },
        ensure: true,
      },
    });
    expect(repeat.status).toBe(200);
    expect((repeat.json.result as { existing: boolean }).existing).toBe(true);
    expect(repeat.json.seq).toBe(seqAfterFirst);

    // Non-ensure fork MUST still refuse 409 name_taken.
    const dupNoEnsure = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "fork",
        stack: stackId,
        branch: otherBranchId,
        name: "main",
        source: { kind: "layer", layer: baseLayerId },
      },
    });
    expect(dupNoEnsure.status).toBe(409);

    // Mismatched branch_id with ensure=true MUST refuse 409 integrity (never misclassified as existing).
    const mismatchId = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "fork",
        stack: stackId,
        branch: otherBranchId,
        name: "main",
        source: { kind: "layer", layer: baseLayerId },
        ensure: true,
      },
    });
    expect(mismatchId.status).toBe(409);
    expect((mismatchId.json.error as { code: string }).code).toBe("integrity");

    // Bad source with ensure=true MUST refuse 404 (never misclassified as existing).
    const badSource = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "fork",
        stack: stackId,
        branch: branchId,
        name: "main",
        source: { kind: "layer", layer: makeTaggedHex(0x99, 0, 33) },
        ensure: true,
      },
    });
    expect(badSource.status).toBe(404);

    // Create and retire a branch, then fork --ensure on the retired name:
    // MUST refuse 409 name_taken with state: "retired" (never resurrected or returned existing).
    const forkRetired = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "fork",
        stack: stackId,
        branch: retiredBranchId,
        name: "ephemeral",
        source: { kind: "layer", layer: baseLayerId },
        ensure: true,
      },
    });
    expect(forkRetired.status).toBe(200);
    const retire = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "mark_branch_removed",
        branch: retiredBranchId,
        removed_ms: Date.now(),
      },
    });
    expect(retire.status).toBe(200);

    const ensureRetired = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "fork",
        stack: stackId,
        branch: retiredBranchId,
        name: "ephemeral",
        source: { kind: "layer", layer: baseLayerId },
        ensure: true,
      },
    });
    expect(ensureRetired.status).toBe(409);
    const retiredErr = ensureRetired.json.error as { code: string; state?: string };
    expect(retiredErr.code).toBe("name_taken");
    expect(retiredErr.state).toBe("retired");
  });
});
