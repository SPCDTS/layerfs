import { env, runDurableObjectAlarm } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { decodeAncestors } from "../src/ancestors";
import { b64ToBytes } from "../src/types";
import {
  apiRequest,
  bytesToB64,
  initStore,
  makeHex,
  makeIdHex,
  makePackDirectoryB64,
  makeTaggedHex,
} from "./helpers";

function makeUniqueHex(ns: number, index: number, lenBytes = 32): string {
  const bytes = new Uint8Array(lenBytes);
  const view = new DataView(bytes.buffer);
  view.setUint32(0, ns >>> 0, false);
  view.setUint32(4, index >>> 0, false);
  for (let i = 8; i < lenBytes; i++) {
    bytes[i] = ((ns * 131 + index * 37 + i * 17) ^ (index >> 8)) & 0xff;
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function drainGcAlarms(
  storeKey: string,
  doStub: DurableObjectStub,
): Promise<Record<string, unknown>> {
  for (let attempt = 0; attempt < 40; attempt++) {
    while (await runDurableObjectAlarm(doStub)) {
      // drain any queued alarm immediately
    }
    const status = await apiRequest(storeKey, "/v1/gc/status", { method: "GET" });
    if (status.json.state === "idle") {
      return status.json;
    }
    // Wait past the 10ms setAlarm(Date.now() + 10) window if an in-flight alarm is finishing
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  const finalStatus = await apiRequest(storeKey, "/v1/gc/status", { method: "GET" });
  return finalStatus.json;
}

describe("Challenger adversarial boundary & regression probes", () => {
  it("Probe 1: handles >90 SQL param batching across publish, fused commit, history ops, and sync", async () => {
    const storeKey = "challenger-batch-90";
    await initStore(storeKey, makeHex(0xa1, 16), "batch-90/");

    const stackId = makeTaggedHex(0x31, 1, 17);
    const branchId = makeTaggedHex(0x11, 2, 17);
    const genesisRoot = makeUniqueHex(1, 10);
    const scope = makeUniqueHex(1, 20);
    const profile = makeUniqueHex(1, 30);

    const initStack = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "initialize_layerstack",
        stack: stackId,
        name: "batch-proj",
        scope,
        profile,
        genesis_root: genesisRoot,
        logical: 0,
      },
    });
    expect(initStack.status).toBe(200);
    const baseLayerId = (initStack.json.result as { stack: { head_layer: string } }).stack.head_layer;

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

    // 1a. /v1/publish with 240 packs + 240 objects (12-hop chain) + 240 inode_values + 240 signatures = 960 rows
    const COUNT = 240;
    const res1 = await apiRequest(storeKey, "/v1/reserve", {
      body: { packs: COUNT, ordinals: COUNT },
    });
    expect(res1.status).toBe(200);
    expect(res1.json.first_pack_id).toBe(1);
    expect(res1.json.first_ordinal).toBe(1);

    const packs1 = [];
    const objects1 = [];
    const inodeValues1 = [];
    const signatures1 = [];

    for (let i = 1; i <= COUNT; i++) {
      packs1.push({
        pack_id: i,
        domain: 0,
        digest: makeUniqueHex(10, i),
        length: 256,
        directory_b64: makePackDirectoryB64(0, 256, 1),
      });
      const objId = makeUniqueHex(20, i);
      const base = i >= 2 && i <= 12 ? makeUniqueHex(20, i - 1) : null;
      objects1.push({
        object_id: objId,
        role: 1,
        canonical_length: 100 + i,
        pack_id: i,
        group_number: i % 16,
        record_number: i,
        base,
      });
      inodeValues1.push({
        first_ordinal: i,
        last_ordinal: i,
        body_b64: bytesToB64(new Uint8Array(12).fill(i & 0xff)),
      });
      signatures1.push({
        slot: i,
        stamp: i + 1,
        object_id: objId,
        signature: makeUniqueHex(30, i),
      });
    }

    const pub1 = await apiRequest(storeKey, "/v1/publish", {
      body: {
        packs: packs1,
        objects: objects1,
        inode_values: inodeValues1,
        signatures: signatures1,
      },
    });
    expect(pub1.status).toBe(200);
    expect(pub1.json.lost).toEqual([]);

    const pub1Entries = pub1.json.change_entries as Array<{ payload: Record<string, unknown> }>;
    expect(pub1Entries.length).toBe(1);
    const pub1Payload = pub1Entries[0].payload as {
      packs: unknown[];
      objects: Array<{ object_id: string; ancestors_b64: string | null }>;
      inode_values: unknown[];
      signatures: unknown[];
    };
    expect(pub1Payload.packs.length).toBe(COUNT);
    expect(pub1Payload.objects.length).toBe(COUNT);
    expect(pub1Payload.inode_values.length).toBe(COUNT);
    expect(pub1Payload.signatures.length).toBe(COUNT);

    // Verify 12th hop in delta chain decoded all 11 ancestors cleanly
    const obj12 = pub1Payload.objects.find((o) => o.object_id === makeUniqueHex(20, 12))!;
    expect(obj12.ancestors_b64).toBeTruthy();
    const decoded12 = decodeAncestors(12, b64ToBytes(obj12.ancestors_b64!));
    expect(decoded12?.length).toBe(11);
    expect(decoded12?.[0].packId).toBe(11);
    expect(decoded12?.[10].packId).toBe(1);

    // 1b. Publish 210 duplicate objects (lost > 90) + 210 signatures referencing existing objects NOT in batch
    // (exercises selectByKeysChunked on missingFromBatch > 90)
    const dupRes = await apiRequest(storeKey, "/v1/reserve", { body: { packs: 1 } });
    expect(dupRes.status).toBe(200);
    const dupPackId = dupRes.json.first_pack_id as number;
    const dupObjects = [];
    const extSigs = [];
    for (let i = 1; i <= 210; i++) {
      dupObjects.push({
        object_id: makeUniqueHex(20, i),
        role: 1,
        canonical_length: 100 + i,
        pack_id: dupPackId,
        group_number: 0,
        record_number: 0,
        base: null,
      });
      extSigs.push({
        slot: 1000 + i,
        stamp: 8192 + 1000 + i + 1,
        object_id: makeUniqueHex(20, i),
        signature: makeUniqueHex(40, i),
      });
    }
    const pubDup = await apiRequest(storeKey, "/v1/publish", {
      body: {
        packs: [
          {
            pack_id: dupPackId,
            domain: 0,
            digest: makeUniqueHex(19, 999),
            length: 256,
            directory_b64: makePackDirectoryB64(0, 256, 1),
          },
        ],
        objects: dupObjects,
        signatures: extSigs,
      },
    });
    expect(pubDup.status).toBe(200);
    expect((pubDup.json.lost as string[]).length).toBe(210);

    // 1c. /v1/commit/fused with 210 packs + 210 objects + 210 inode_values + 210 signatures
    // PLUS 220 binding_hint_blocks across 110 unique grp values (> 90 params in both select & insert)
    const FUSED_COUNT = 210;
    const resFused = await apiRequest(storeKey, "/v1/reserve", {
      body: { packs: FUSED_COUNT, ordinals: FUSED_COUNT },
    });
    expect(resFused.status).toBe(200);
    const firstPack2 = resFused.json.first_pack_id as number;
    const firstOrd2 = resFused.json.first_ordinal as number;

    const packs2 = [];
    const objects2 = [];
    const inodeValues2 = [];
    const signatures2 = [];
    for (let i = 0; i < FUSED_COUNT; i++) {
      packs2.push({
        pack_id: firstPack2 + i,
        domain: 0,
        digest: makeUniqueHex(50, i),
        length: 256,
        directory_b64: makePackDirectoryB64(0, 256, 1),
      });
      const objId = makeUniqueHex(60, i);
      objects2.push({
        object_id: objId,
        role: 1,
        canonical_length: 200 + i,
        pack_id: firstPack2 + i,
        group_number: 0,
        record_number: 0,
        base: null,
      });
      inodeValues2.push({
        first_ordinal: firstOrd2 + i,
        last_ordinal: firstOrd2 + i,
        body_b64: bytesToB64(new Uint8Array(12).fill(9)),
      });
      signatures2.push({
        slot: 2000 + i,
        stamp: 2000 + i + 1,
        object_id: objId,
        signature: makeUniqueHex(70, i),
      });
    }
    const hintBlocks = [];
    for (let i = 0; i < 220; i++) {
      hintBlocks.push({
        grp: i % 110,
        body_b64: bytesToB64(new Uint8Array(16).fill(i & 0xff)),
      });
    }

    const candidateRoot = makeUniqueHex(60, 0);
    const fused = await apiRequest(storeKey, "/v1/commit/fused", {
      body: {
        catalog_incarnation: 1,
        branch: branchId,
        expected_head: null,
        expected_base: baseLayerId,
        expected_root: genesisRoot,
        candidate_root: candidateRoot,
        profile,
        scope,
        tail: {
          packs: packs2,
          objects: objects2,
          inode_values: inodeValues2,
          signatures: signatures2,
        },
        binding_hint_blocks: hintBlocks,
        meta: {
          via: 1,
          message: "large batched fused commit",
          caller: "challenger",
          attempt: makeUniqueHex(88, 1, 16),
        },
      },
    });
    expect(fused.status).toBe(200);
    expect(fused.json.outcome).toBe("committed");

    // 1d. Large record_file_digests (300 rows) and record_bindings (300 blocks across 150 groups)
    const digestRows = [];
    for (let i = 0; i < 300; i++) {
      digestRows.push({
        digest: makeUniqueHex(80, i),
        length: 200_000 + i,
        root: makeUniqueHex(81, i),
      });
    }
    const recDigests = await apiRequest(storeKey, "/v1/history/op", {
      body: { op: "record_file_digests", rows: digestRows },
    });
    expect(recDigests.status).toBe(200);
    expect((recDigests.json.result as { count: number }).count).toBe(300);

    const bindingBlocks = [];
    for (let i = 0; i < 300; i++) {
      bindingBlocks.push({
        grp: 200 + (i % 150),
        body_b64: bytesToB64(new Uint8Array(12).fill(i & 0xff)),
      });
    }
    const recBindings = await apiRequest(storeKey, "/v1/history/op", {
      body: { op: "record_bindings", blocks: bindingBlocks },
    });
    expect(recBindings.status).toBe(200);
    expect((recBindings.json.result as { count: number }).count).toBe(300);

    // 1e. Large gc_liveness (250 intents) and >1024 publication row bound enforcement
    const intents250 = [];
    for (let i = 0; i < 250; i++) {
      intents250.push({
        op_id: makeUniqueHex(90, i, 16),
        kind: "mount",
        scope_kind: "branch",
        scope_id: branchId,
        machine: `host-${i % 5}`,
        machine_incarnation: `p1:host.${i % 5}:100:n${i}`,
      });
    }
    const liveness = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "gc_liveness",
        intents: intents250,
        place_view: { machines: { "host-0": "p1:host.0:200:new" } },
      },
    });
    expect(liveness.status).toBe(200);
    expect(((liveness.json.result as { verdicts: string[] }).verdicts).length).toBe(250);

    // Verify 1025 rows in a single publication is rejected with 400 malformed
    const overObjects = [];
    for (let i = 0; i < 1025; i++) {
      overObjects.push({
        object_id: makeUniqueHex(95, i),
        role: 1,
        canonical_length: 64,
        pack_id: 1,
        group_number: 0,
        record_number: 0,
      });
    }
    const overPub = await apiRequest(storeKey, "/v1/publish", {
      body: { packs: [], objects: overObjects },
    });
    expect(overPub.status).toBe(400);

    // 1f. Large change_log + paginated /v1/sync across >100 entries
    for (let i = 0; i < 110; i++) {
      const r = await apiRequest(storeKey, "/v1/reserve", { body: { packs: 1 } });
      expect(r.status).toBe(200);
    }
    let afterSeq = 0;
    const seenSeqs: number[] = [];
    while (true) {
      const page = await apiRequest(storeKey, `/v1/sync?after_seq=${afterSeq}&limit=40`, {
        method: "GET",
      });
      expect(page.status).toBe(200);
      expect(page.json.reset_required).toBe(false);
      const entries = page.json.entries as Array<{ seq: number }>;
      for (const e of entries) {
        seenSeqs.push(e.seq);
      }
      if (!page.json.has_more) {
        expect(afterSeq === 0 ? seenSeqs[seenSeqs.length - 1] : entries[entries.length - 1]?.seq ?? afterSeq).toBe(
          page.json.head_seq,
        );
        break;
      }
      afterSeq = entries[entries.length - 1].seq;
    }
    expect(seenSeqs.length).toBeGreaterThan(110);
    for (let i = 1; i < seenSeqs.length; i++) {
      expect(seenSeqs[i]).toBeGreaterThan(seenSeqs[i - 1]);
    }
  });

  it("Probe 2: strictly refuses duplicate attempt nonces (sequential, concurrent, case-insensitive, cross-endpoint)", async () => {
    const storeKey = "challenger-dup-attempt";
    await initStore(storeKey, makeHex(0xb2, 16), "dup-attempt/");

    const stackId = makeTaggedHex(0x31, 11, 17);
    const branchId = makeTaggedHex(0x11, 12, 17);
    const branchMergeId = makeTaggedHex(0x11, 13, 17);
    const genesisRoot = makeIdHex(1100);
    const scope = makeIdHex(1101);
    const profile = makeIdHex(1102);

    const initStack = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "initialize_layerstack",
        stack: stackId,
        name: "attempt-proj",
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

    // 2a. Missing attempt on /v1/commit/fused is rejected 400
    const missingAttempt = await apiRequest(storeKey, "/v1/commit/fused", {
      body: {
        catalog_incarnation: 1,
        branch: branchId,
        expected_head: null,
        expected_base: baseLayerId,
        expected_root: genesisRoot,
        candidate_root: makeIdHex(1110),
        profile,
        scope,
        meta: { via: 1 },
      },
    });
    expect(missingAttempt.status).toBe(400);

    // 2b. Concurrent /v1/commit/fused race with identical attempt nonce (10 simultaneous calls)
    const concurrentAttempt = makeIdHex(1120, 16);
    const root1 = makeIdHex(1121);
    const concurrentFusedCalls = Array.from({ length: 10 }, () =>
      apiRequest(storeKey, "/v1/commit/fused", {
        body: {
          catalog_incarnation: 1,
          branch: branchId,
          expected_head: null,
          expected_base: baseLayerId,
          expected_root: genesisRoot,
          candidate_root: root1,
          profile,
          scope,
          meta: { via: 1, attempt: concurrentAttempt },
        },
      }),
    );
    const concurrentResults = await Promise.all(concurrentFusedCalls);
    const committed = concurrentResults.filter(
      (r) => r.status === 200 && r.json.outcome === "committed",
    );
    const refused = concurrentResults.filter(
      (r) => r.status === 409 && r.json.outcome === "race",
    );
    expect(committed.length).toBe(1);
    expect(refused.length).toBe(9);
    const commit1Id = committed[0].json.commit_id as string;

    // 2c. Sequential replay of identical attempt (exact payload, new payload, uppercase hex, force=true)
    const seqSamePayload = await apiRequest(storeKey, "/v1/commit/fused", {
      body: {
        catalog_incarnation: 1,
        branch: branchId,
        expected_head: null,
        expected_base: baseLayerId,
        expected_root: genesisRoot,
        candidate_root: root1,
        profile,
        scope,
        meta: { via: 1, attempt: concurrentAttempt },
      },
    });
    expect(seqSamePayload.status).toBe(409);
    expect(seqSamePayload.json.outcome).toBe("race");
    expect(seqSamePayload.json.reason).toBe("duplicate_attempt");

    const seqNewPayloadUpper = await apiRequest(storeKey, "/v1/commit/fused", {
      body: {
        catalog_incarnation: 1,
        branch: branchId,
        expected_head: commit1Id,
        expected_base: baseLayerId,
        expected_root: root1,
        candidate_root: makeIdHex(1122),
        profile,
        scope,
        force: true,
        meta: { via: 1, attempt: concurrentAttempt.toUpperCase() },
      },
    });
    expect(seqNewPayloadUpper.status).toBe(409);
    expect(seqNewPayloadUpper.json.outcome).toBe("race");
    expect(seqNewPayloadUpper.json.reason).toBe("duplicate_attempt");

    // 2d. Cross-endpoint: /v1/history/op commit_branch & merge_branch reusing fused attempt -> 409 race
    const crossHistory = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "commit_branch",
        branch: branchId,
        expected_head: commit1Id,
        expected_base: baseLayerId,
        expected_root: root1,
        candidate_root: makeIdHex(1123),
        profile,
        scope,
        meta: { via: 1, attempt: concurrentAttempt },
      },
    });
    expect(crossHistory.status).toBe(409);
    expect((crossHistory.json.error as { code: string }).code).toBe("race");

    const crossMerge = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "merge_branch",
        stack: stackId,
        branch: branchMergeId,
        name: "merge-dup",
        sides: [
          { kind: "main", node: baseLayerId },
          { kind: "branch", branch: branchId, node: commit1Id },
        ],
        head: {
          kind: "commit",
          base: baseLayerId,
          parent: null,
          second_parent: commit1Id,
          root: makeIdHex(1124),
          meta: { via: 3, attempt: concurrentAttempt },
        },
      },
    });
    expect(crossMerge.status).toBe(409);
    expect((crossMerge.json.error as { code: string }).code).toBe("race");

    // 2e. Concurrent /v1/history/op commit_branch with identical attempt nonce (8 simultaneous calls)
    const histAttempt = makeIdHex(1130, 16);
    const root2 = makeIdHex(1131);
    const histCalls = Array.from({ length: 8 }, () =>
      apiRequest(storeKey, "/v1/history/op", {
        body: {
          op: "commit_branch",
          branch: branchId,
          expected_head: commit1Id,
          expected_base: baseLayerId,
          expected_root: root1,
          candidate_root: root2,
          profile,
          scope,
          meta: { via: 2, attempt: histAttempt },
        },
      }),
    );
    const histResults = await Promise.all(histCalls);
    const histOk = histResults.filter(
      (r) => r.status === 200 && (r.json.result as { outcome?: string })?.outcome === "committed",
    );
    const histRefused = histResults.filter(
      (r) => r.status === 409 && (r.json.error as { code?: string })?.code === "race",
    );
    expect(histOk.length).toBe(1);
    expect(histRefused.length).toBe(7);

    const commit2Id = ((histOk[0].json.result as { commit: { commit_id: string } }).commit).commit_id;

    // Sequential replay on commit_branch (even with candidate_root === currentRoot) -> 409 race, NEVER up_to_date
    const histReplayUpToDate = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "commit_branch",
        branch: branchId,
        expected_head: commit2Id,
        expected_base: baseLayerId,
        expected_root: root2,
        candidate_root: root2,
        profile,
        scope,
        meta: { via: 2, attempt: histAttempt },
      },
    });
    expect(histReplayUpToDate.status).toBe(409);
    expect((histReplayUpToDate.json.error as { code: string }).code).toBe("race");

    // Cross-endpoint: /v1/commit/fused reusing commit_branch attempt -> 409 race
    const crossFused = await apiRequest(storeKey, "/v1/commit/fused", {
      body: {
        catalog_incarnation: 1,
        branch: branchId,
        expected_head: commit2Id,
        expected_base: baseLayerId,
        expected_root: root2,
        candidate_root: makeIdHex(1132),
        profile,
        scope,
        meta: { via: 1, attempt: histAttempt },
      },
    });
    expect(crossFused.status).toBe(409);
    expect(crossFused.json.outcome).toBe("race");
    expect(crossFused.json.reason).toBe("duplicate_attempt");
  });

  it("Probe 3a: enforces r2_prefix isolation (prefixA/, prefixB/, prefixA/sub/) and orphan GC grace guard", async () => {
    const storeA = "challenger-gc-a";
    const storeB = "challenger-gc-b";
    const storeSub = "challenger-gc-sub";

    await initStore(storeA, makeHex(0xc1, 16), "prefixA/");
    await initStore(storeB, makeHex(0xc2, 16), "prefixB/");
    await initStore(storeSub, makeHex(0xc3, 16), "prefixA/sub/");

    const liveObjA = makeIdHex(2001);
    const liveDigestA = makeIdHex(2101);
    const deadDigestA = makeIdHex(2102);
    const agedOrphanA = makeIdHex(2103);
    const freshOrphanA = makeIdHex(2104);
    const agedOrphanB = makeIdHex(2105);
    const agedOrphanSub = makeIdHex(2106);

    // Upload live, dead, and aged orphans first
    await env.PACKS_BUCKET.put(`prefixA/packs/${liveDigestA}`, new Uint8Array(64).fill(1));
    await env.PACKS_BUCKET.put(`prefixA/packs/${deadDigestA}`, new Uint8Array(64).fill(2));
    await env.PACKS_BUCKET.put(`prefixA/packs/${agedOrphanA}`, new Uint8Array(64).fill(3));
    await env.PACKS_BUCKET.put(`prefixA/packs/non-hex-artifact`, new Uint8Array(32).fill(4));
    await env.PACKS_BUCKET.put(`prefixB/packs/${agedOrphanB}`, new Uint8Array(64).fill(5));
    await env.PACKS_BUCKET.put(`prefixA/sub/packs/${agedOrphanSub}`, new Uint8Array(64).fill(6));

    await apiRequest(storeA, "/v1/reserve", { body: { packs: 2 } });
    const pubA = await apiRequest(storeA, "/v1/publish", {
      body: {
        packs: [
          {
            pack_id: 1,
            domain: 0,
            digest: liveDigestA,
            length: 64,
            directory_b64: makePackDirectoryB64(0, 64, 1),
          },
          {
            pack_id: 2,
            domain: 0,
            digest: deadDigestA,
            length: 64,
            directory_b64: makePackDirectoryB64(0, 64, 1),
          },
        ],
        objects: [
          {
            object_id: liveObjA,
            role: 1,
            canonical_length: 32,
            pack_id: 1,
            group_number: 0,
            record_number: 0,
          },
        ],
      },
    });
    expect(pubA.status).toBe(200);

    // Anchor liveObjA in storeA history
    const initStackA = await apiRequest(storeA, "/v1/history/op", {
      body: {
        op: "initialize_layerstack",
        stack: makeTaggedHex(0x31, 30, 17),
        name: "iso-proj",
        scope: makeIdHex(2201),
        profile: makeIdHex(2202),
        genesis_root: liveObjA,
        logical: 0,
      },
    });
    expect(initStackA.status).toBe(200);

    // Age agedOrphanA, agedOrphanB, agedOrphanSub past GRACE_MS using R2 uploaded timestamps
    const GRACE_MS = 2_000;
    const agedMeta = await env.PACKS_BUCKET.head(`prefixA/packs/${agedOrphanA}`);
    expect(agedMeta).not.toBeNull();
    const waitRun1Ms = Math.max(0, agedMeta!.uploaded.getTime() + GRACE_MS + 250 - Date.now());
    if (waitRun1Ms > 0) {
      await new Promise((resolve) => setTimeout(resolve, waitRun1Ms));
    }

    // Upload freshOrphanA right NOW (< GRACE_MS grace)
    await env.PACKS_BUCKET.put(`prefixA/packs/${freshOrphanA}`, new Uint8Array(64).fill(7));

    const gcRun1 = await apiRequest(storeA, "/v1/gc/run", {
      body: { grace_ms: GRACE_MS },
    });
    expect(gcRun1.status).toBe(200);

    const doStubA = env.STORE_DO.get(env.STORE_DO.idFromName(storeA));
    const status1 = { json: await drainGcAlarms(storeA, doStubA) };
    const run1DoneMs = Date.now();
    expect(status1.json.state).toBe("idle");
    expect(status1.json.orphan_swept).toBe(1);

    // Aged orphan under prefixA/ is swept; fresh orphan, live pack, non-hex key, prefixB/, and prefixA/sub/ are spared
    expect(await env.PACKS_BUCKET.get(`prefixA/packs/${agedOrphanA}`)).toBeNull();
    expect(await env.PACKS_BUCKET.get(`prefixA/packs/${freshOrphanA}`)).not.toBeNull();
    expect(await env.PACKS_BUCKET.get(`prefixA/packs/${liveDigestA}`)).not.toBeNull();
    expect(await env.PACKS_BUCKET.get(`prefixA/packs/non-hex-artifact`)).not.toBeNull();
    expect(await env.PACKS_BUCKET.get(`prefixB/packs/${agedOrphanB}`)).not.toBeNull();
    expect(await env.PACKS_BUCKET.get(`prefixA/sub/packs/${agedOrphanSub}`)).not.toBeNull();
    // deadDigestA was marked with grace_until_ms = now + GRACE_MS in Run 1, so still spared here
    expect(await env.PACKS_BUCKET.get(`prefixA/packs/${deadDigestA}`)).not.toBeNull();

    // Wait past grace_until_ms for deadDigestA & freshOrphanA, upload a brand new orphan, and run Run 2
    const freshMeta = await env.PACKS_BUCKET.head(`prefixA/packs/${freshOrphanA}`);
    expect(freshMeta).not.toBeNull();
    const waitRun2Ms = Math.max(
      0,
      Math.max(freshMeta!.uploaded.getTime(), run1DoneMs) + GRACE_MS + 250 - Date.now(),
    );
    if (waitRun2Ms > 0) {
      await new Promise((resolve) => setTimeout(resolve, waitRun2Ms));
    }
    const brandNewOrphanA = makeIdHex(2107);
    await env.PACKS_BUCKET.put(`prefixA/packs/${brandNewOrphanA}`, new Uint8Array(64).fill(8));

    const gcRun2 = await apiRequest(storeA, "/v1/gc/run", {
      body: { grace_ms: GRACE_MS },
    });
    expect(gcRun2.status).toBe(200);
    const status2 = { json: await drainGcAlarms(storeA, doStubA) };
    expect(status2.json.state).toBe("idle");
    expect(status2.json.swept_packs).toBe(1);
    expect(status2.json.orphan_swept).toBe(1);

    expect(await env.PACKS_BUCKET.get(`prefixA/packs/${deadDigestA}`)).toBeNull();
    expect(await env.PACKS_BUCKET.get(`prefixA/packs/${freshOrphanA}`)).toBeNull();
    expect(await env.PACKS_BUCKET.get(`prefixA/packs/${brandNewOrphanA}`)).not.toBeNull();
    expect(await env.PACKS_BUCKET.get(`prefixA/packs/${liveDigestA}`)).not.toBeNull();
    expect(await env.PACKS_BUCKET.get(`prefixB/packs/${agedOrphanB}`)).not.toBeNull();
    expect(await env.PACKS_BUCKET.get(`prefixA/sub/packs/${agedOrphanSub}`)).not.toBeNull();
  });

  it("Probe 3b (regression): sweeps ALL >50 eligible dead packs across stepped alarm ticks instead of truncating at MARK_PACK_BATCH=50", async () => {
    const storeKey = "challenger-gc-many-dead";
    await initStore(storeKey, makeHex(0xc4, 16), "prefix-many/");

    const TOTAL_DEAD = 65;
    await apiRequest(storeKey, "/v1/reserve", { body: { packs: TOTAL_DEAD } });

    const packs = [];
    const digests: string[] = [];
    for (let i = 1; i <= TOTAL_DEAD; i++) {
      const d = makeIdHex(3000 + i);
      digests.push(d);
      await env.PACKS_BUCKET.put(`prefix-many/packs/${d}`, new Uint8Array(64).fill(i & 0xff));
      packs.push({
        pack_id: i,
        domain: 0,
        digest: d,
        length: 64,
        directory_b64: makePackDirectoryB64(0, 64, 1),
      });
    }
    const pub = await apiRequest(storeKey, "/v1/publish", {
      body: { packs, objects: [] },
    });
    expect(pub.status).toBe(200);

    const gcRun = await apiRequest(storeKey, "/v1/gc/run", {
      body: { grace_ms: 0 },
    });
    expect(gcRun.status).toBe(200);

    const doStub = env.STORE_DO.get(env.STORE_DO.idFromName(storeKey));
    const status = { json: await drainGcAlarms(storeKey, doStub) };
    expect(status.json.state).toBe("idle");
    // Regression assertion: all 65 eligible dead packs must be swept (not truncated at 50)
    expect(status.json.pending_pack_gc).toBe(0);
    expect(status.json.swept_packs).toBe(TOTAL_DEAD);
    for (const d of digests) {
      expect(await env.PACKS_BUCKET.get(`prefix-many/packs/${d}`)).toBeNull();
    }
  });

  it("Probe 3c (regression): sweep_packs does not delete an R2 blob still referenced by a live pack sharing the same digest", async () => {
    const storeKey = "challenger-gc-shared-digest";
    await initStore(storeKey, makeHex(0xc5, 16), "prefix-shared/");

    const sharedDigest = makeIdHex(4001);
    const liveObjId = makeIdHex(4002);
    await env.PACKS_BUCKET.put(`prefix-shared/packs/${sharedDigest}`, new Uint8Array(64).fill(0x5a));

    await apiRequest(storeKey, "/v1/reserve", { body: { packs: 2 } });
    const pub = await apiRequest(storeKey, "/v1/publish", {
      body: {
        packs: [
          {
            pack_id: 1,
            domain: 0,
            digest: sharedDigest,
            length: 64,
            directory_b64: makePackDirectoryB64(0, 64, 1),
          },
          {
            pack_id: 2,
            domain: 0,
            digest: sharedDigest,
            length: 64,
            directory_b64: makePackDirectoryB64(0, 64, 1),
          },
        ],
        objects: [
          {
            object_id: liveObjId,
            role: 1,
            canonical_length: 32,
            pack_id: 2,
            group_number: 0,
            record_number: 0,
          },
        ],
      },
    });
    expect(pub.status).toBe(200);

    // Anchor liveObjId (pack_id 2) in history, leaving pack_id 1 dead with identical digest
    await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "initialize_layerstack",
        stack: makeTaggedHex(0x31, 44, 17),
        name: "shared-digest-proj",
        scope: makeIdHex(4003),
        profile: makeIdHex(4004),
        genesis_root: liveObjId,
        logical: 0,
      },
    });

    const gcRun = await apiRequest(storeKey, "/v1/gc/run", {
      body: { grace_ms: 0 },
    });
    expect(gcRun.status).toBe(200);

    const doStub = env.STORE_DO.get(env.STORE_DO.idFromName(storeKey));
    const status = await drainGcAlarms(storeKey, doStub);
    expect(status.state).toBe("idle");

    // Live pack 2 still needs this R2 object; sweeping dead pack 1 must NOT delete it
    expect(await env.PACKS_BUCKET.get(`prefix-shared/packs/${sharedDigest}`)).not.toBeNull();
  });

  it("Probe 4: validates snapshot compaction (min_seq <= snapshot_seq + 1), reset_required sync, and gzip stream round-trip", async () => {
    const storeKey = "challenger-snap-compact";
    await initStore(storeKey, makeHex(0xd1, 16), "snap-roundtrip/");

    const stackId = makeTaggedHex(0x31, 61, 17);
    const branchA = makeTaggedHex(0x11, 62, 17);
    const branchB = makeTaggedHex(0x11, 63, 17);
    const genesisRoot = makeIdHex(5001);
    const scope = makeIdHex(5002);
    const profile = makeIdHex(5003);

    const initStack = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "initialize_layerstack",
        stack: stackId,
        name: "snap-proj",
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
        branch: branchA,
        name: "main",
        source: { kind: "layer", layer: baseLayerId },
      },
    });
    await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "fork",
        stack: stackId,
        branch: branchB,
        name: "retired-branch",
        source: { kind: "layer", layer: baseLayerId },
      },
    });

    // Populate >100 KB of catalog rows across packs, objects, inode_values, signatures, commits, hints, digests, path_removed, gc_intent
    const N = 200;
    await apiRequest(storeKey, "/v1/reserve", { body: { packs: N, ordinals: N } });
    const packs = [];
    const objects = [];
    const inodeValues = [];
    const signatures = [];
    for (let i = 1; i <= N; i++) {
      packs.push({
        pack_id: i,
        domain: 0,
        digest: makeIdHex(5100 + i),
        length: 256,
        directory_b64: makePackDirectoryB64(0, 256, 4),
      });
      const objId = makeIdHex(5500 + i);
      objects.push({
        object_id: objId,
        role: 1,
        canonical_length: 128 + i,
        pack_id: i,
        group_number: 0,
        record_number: 0,
        base: i > 1 && i <= 5 ? makeIdHex(5500 + i - 1) : null,
      });
      inodeValues.push({
        first_ordinal: i,
        last_ordinal: i,
        body_b64: bytesToB64(new Uint8Array(64).fill(i & 0xff)),
      });
      signatures.push({
        slot: i,
        stamp: i + 1,
        object_id: objId,
        signature: makeIdHex(5900 + i),
      });
    }

    const root1 = makeIdHex(5501);
    const fused = await apiRequest(storeKey, "/v1/commit/fused", {
      body: {
        catalog_incarnation: 1,
        branch: branchA,
        expected_head: null,
        expected_base: baseLayerId,
        expected_root: genesisRoot,
        candidate_root: root1,
        profile,
        scope,
        tail: { packs, objects, inode_values: inodeValues, signatures },
        binding_hint_blocks: [{ grp: 0, body_b64: bytesToB64(new Uint8Array(32).fill(0xaa)) }],
        meta: {
          via: 1,
          message: "snapshot commit — unicode 🚀",
          caller: "alice-utf8-✓",
          lww_b64: bytesToB64(new Uint8Array([0, 1, 2, 255])),
          attempt: makeIdHex(5999, 16),
        },
      },
    });
    expect(fused.status).toBe(200);
    const commit1Id = fused.json.commit_id as string;

    await apiRequest(storeKey, "/v1/history/op", {
      body: { op: "mark_branch_removed", branch: branchB, removed_ms: Date.now() },
    });
    await apiRequest(storeKey, "/v1/history/op", {
      body: { op: "remove_path", stack: stackId, path: "/var/cache/secret", removed_ms: Date.now() },
    });
    await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "gc_register",
        intent: {
          op_id: makeIdHex(6001, 16),
          kind: "init",
          scope_kind: "project",
          scope_id: stackId,
          project_id: stackId,
          project: "snap-proj",
        },
      },
    });

    // Take snapshot + compact change_log
    const snap = await apiRequest(storeKey, "/v1/snapshot", { body: { compact: true } });
    expect(snap.status).toBe(200);
    const snapSeq = snap.json.snapshot_seq as number;
    const snapKey = snap.json.snapshot_key as string;
    expect(snapSeq).toBeGreaterThan(0);
    expect(snap.json.compacted_rows).toBe(snapSeq);

    // Check sync boundary right after compaction
    const syncStale0 = await apiRequest(storeKey, "/v1/sync?after_seq=0&limit=50", { method: "GET" });
    expect(syncStale0.status).toBe(200);
    expect(syncStale0.json.reset_required).toBe(true);
    expect(syncStale0.json.snapshot_seq).toBe(snapSeq);
    expect(syncStale0.json.snapshot_key).toBe(snapKey);
    expect(syncStale0.json.min_seq as number).toBeLessThanOrEqual(snapSeq + 1);
    expect(syncStale0.json.min_seq).toBe(snapSeq + 1);

    const syncExact = await apiRequest(storeKey, `/v1/sync?after_seq=${snapSeq}&limit=50`, {
      method: "GET",
    });
    expect(syncExact.status).toBe(200);
    expect(syncExact.json.reset_required).toBe(false);
    expect(syncExact.json.entries).toEqual([]);

    // Append 3 post-snapshot mutations (cold rehydration tail)
    const post1 = await apiRequest(storeKey, "/v1/reserve", { body: { packs: 1 } });
    expect(post1.status).toBe(200);
    const post2 = await apiRequest(storeKey, "/v1/history/op", {
      body: { op: "reserve_inodes", scope, count: 5 },
    });
    expect(post2.status).toBe(200);
    const post3 = await apiRequest(storeKey, "/v1/commit/fused", {
      body: {
        catalog_incarnation: 1,
        branch: branchA,
        expected_head: commit1Id,
        expected_base: baseLayerId,
        expected_root: root1,
        candidate_root: makeIdHex(6002),
        profile,
        scope,
        meta: { via: 1, message: "post-snapshot commit", attempt: makeIdHex(6003, 16) },
      },
    });
    expect(post3.status).toBe(200);
    const headAfterPost3 = post3.json.head_seq as number;
    expect(headAfterPost3).toBe(snapSeq + 3);

    // after_seq=0 and after_seq=snapSeq-1 still require reset, and min_seq <= snapshot_seq + 1
    for (const staleAfter of [0, snapSeq - 1]) {
      const s = await apiRequest(storeKey, `/v1/sync?after_seq=${staleAfter}&limit=50`, {
        method: "GET",
      });
      expect(s.status).toBe(200);
      expect(s.json.reset_required).toBe(true);
      expect(s.json.min_seq as number).toBeLessThanOrEqual(snapSeq + 1);
    }

    // Cold rehydration: GET /v1/snapshot + GET /v1/sync?after_seq=snapSeq
    const snapGet = await apiRequest(storeKey, "/v1/snapshot", { method: "GET" });
    expect(snapGet.status).toBe(200);
    expect(snapGet.response.headers.get("Content-Type")).toBe("application/x-ndjson");
    expect(snapGet.response.headers.get("X-Layerfs-Snapshot-Seq")).toBe(String(snapSeq));
    expect(snapGet.text.length).toBeGreaterThan(50_000);

    // Independently verify the R2 object is valid gzip bytes and decompresses identically
    const r2Obj = await env.PACKS_BUCKET.get(snapKey);
    expect(r2Obj).not.toBeNull();
    const rawGz = new Uint8Array(await r2Obj!.arrayBuffer());
    expect(rawGz[0]).toBe(0x1f);
    expect(rawGz[1]).toBe(0x8b);
    const decompressedText = await new Response(
      new Blob([rawGz]).stream().pipeThrough(new DecompressionStream("gzip")),
    ).text();
    expect(decompressedText).toBe(snapGet.text);

    // Validate NDJSON structure, row count, and UTF-8/binary round-trip
    const lines = snapGet.text
      .trim()
      .split("\n")
      .map((l) => JSON.parse(l) as { type: string; table?: string; row?: Record<string, unknown>; row_count?: number; snapshot_seq?: number });
    expect(lines[0].type).toBe("header");
    expect(lines[0].snapshot_seq).toBe(snapSeq);
    const footer = lines[lines.length - 1];
    expect(footer.type).toBe("footer");
    expect(footer.snapshot_seq).toBe(snapSeq);
    expect(footer.row_count).toBe(lines.length - 2);

    const commitRows = lines.filter((l) => l.table === "commit");
    expect(commitRows.length).toBe(1);
    expect(commitRows[0].row?.message).toBe("snapshot commit — unicode 🚀");
    expect(commitRows[0].row?.caller).toBe("alice-utf8-✓");
    expect(commitRows[0].row?.lww_b64).toBe(bytesToB64(new Uint8Array([0, 1, 2, 255])));

    const packRows = lines.filter((l) => l.table === "pack");
    expect(packRows.length).toBe(N);
    const objRows = lines.filter((l) => l.table === "object_location");
    expect(objRows.length).toBe(N);
    expect(lines.some((l) => l.table === "branch_retired")).toBe(true);
    expect(lines.some((l) => l.table === "path_removed")).toBe(true);
    expect(lines.some((l) => l.table === "gc_intent")).toBe(true);

    // Apply delta after snapshot_seq
    const rehydrateDelta = await apiRequest(storeKey, `/v1/sync?after_seq=${snapSeq}&limit=50`, {
      method: "GET",
    });
    expect(rehydrateDelta.status).toBe(200);
    expect(rehydrateDelta.json.reset_required).toBe(false);
    const deltaEntries = rehydrateDelta.json.entries as Array<{ seq: number; kind: string }>;
    expect(deltaEntries.map((e) => e.seq)).toEqual([snapSeq + 1, snapSeq + 2, snapSeq + 3]);
    expect(deltaEntries.map((e) => e.kind)).toEqual(["reserve", "reserve_inodes", "commit_fused"]);
  });
});
