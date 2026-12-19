import { env, runDurableObjectAlarm } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  apiRequest,
  bytesToB64,
  initStore,
  makeHex,
  makeIdHex,
  makePackDirectoryB64,
  makeTaggedHex,
} from "./helpers";
import { wasmCrc32c } from "../src/wasm";

describe("LayerfsStoreDO history ops, sync/snapshot gzip, leases & alarm GC", () => {
  it("executes full HistoryCatalog graph, counters, indexes, removals, sync & gzip snapshot roundtrip", async () => {
    const storeKey = "store-history-snap";
    await initStore(storeKey, makeHex(0x33, 16), "ns-history/");

    const stackId = makeTaggedHex(0x31, 10, 17);
    const branchA = makeTaggedHex(0x11, 11, 17);
    const branchB = makeTaggedHex(0x11, 12, 17);
    const mergeBranchId = makeTaggedHex(0x11, 13, 17);
    const genesisRoot = makeIdHex(100);
    const scope = makeIdHex(101);
    const profile = makeIdHex(102);

    const initStack = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "initialize_layerstack",
        stack: stackId,
        name: "monorepo",
        scope,
        profile,
        genesis_root: genesisRoot,
        logical: 0,
      },
    });
    expect(initStack.status).toBe(200);
    const genesisId = (initStack.json.result as { stack: { head_layer: string } }).stack.head_layer;

    // Fork branchA
    const forkA = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "fork",
        stack: stackId,
        branch: branchA,
        name: "feat-a",
        source: { kind: "layer", layer: genesisId },
      },
    });
    expect(forkA.status).toBe(200);

    // Commit onto branchA via commit_branch
    const rootA = makeIdHex(110);
    const attemptA = makeIdHex(201, 16);
    const commitA = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "commit_branch",
        branch: branchA,
        expected_head: null,
        expected_base: genesisId,
        expected_root: genesisRoot,
        candidate_root: rootA,
        profile,
        scope,
        meta: { via: 1, message: "commit A", logical: 64, attempt: attemptA },
      },
    });
    expect(commitA.status).toBe(200);
    const commitAId = ((commitA.json.result as { commit: { commit_id: string } }).commit).commit_id;

    // Promote branchA commit into main layer stack
    const addLayer = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "add_layer",
        stack: stackId,
        branch: branchA,
        commit: commitAId,
        expected_stack_head: genesisId,
        expected_branch_base: genesisId,
      },
    });
    expect(addLayer.status).toBe(200);
    const layer1Id = (addLayer.json.result as { layer: { id: string } }).layer.id;

    // Fork branchB from layer1Id and commit rootB
    await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "fork",
        stack: stackId,
        branch: branchB,
        name: "feat-b",
        source: { kind: "layer", layer: layer1Id },
      },
    });
    const rootB = makeIdHex(111);
    const commitB = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "commit_branch",
        branch: branchB,
        expected_head: null,
        expected_base: layer1Id,
        expected_root: rootA,
        candidate_root: rootB,
        profile,
        scope,
        meta: { via: 2, message: "commit B", logical: 128, attempt: makeIdHex(202, 16) },
      },
    });
    expect(commitB.status).toBe(200);
    const commitBId = ((commitB.json.result as { commit: { commit_id: string } }).commit).commit_id;

    // Merge main + branchB into a new merge branch
    const mergeRoot = makeIdHex(112);
    const mergeRes = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "merge_branch",
        stack: stackId,
        branch: mergeBranchId,
        name: "merge-b",
        sides: [
          { kind: "main", node: layer1Id },
          { kind: "branch", branch: branchB, node: commitBId },
        ],
        head: {
          kind: "commit",
          base: layer1Id,
          parent: null,
          second_parent: commitBId,
          root: mergeRoot,
          meta: { via: 3, message: "merge B into main", attempt: makeIdHex(203, 16) },
        },
      },
    });
    expect(mergeRes.status).toBe(200);

    // Reserve inodes, record bindings, record file digests, record_init
    const inodes = await apiRequest(storeKey, "/v1/history/op", {
      body: { op: "reserve_inodes", scope, count: 10 },
    });
    expect(inodes.status).toBe(200);
    expect((inodes.json.result as { reservation: { start: number } }).reservation.start).toBe(1);

    const bindings = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "record_bindings",
        blocks: [{ grp: 1, body_b64: bytesToB64(new Uint8Array(12).fill(3)) }],
      },
    });
    expect(bindings.status).toBe(200);

    const digests = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "record_file_digests",
        rows: [
          { digest: makeIdHex(300), length: 100, root: makeIdHex(301) }, // < 131072 skipped
          { digest: makeIdHex(302), length: 200_000, root: makeIdHex(303) },
        ],
      },
    });
    expect(digests.status).toBe(200);
    expect((digests.json.result as { count: number }).count).toBe(1);

    const recInit = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "record_init",
        entries: 5,
        files: 3,
        bytes: 1024,
        canonical: 1024,
        stored: 512,
        metadata: 256,
        millis: 15,
      },
    });
    expect(recInit.status).toBe(200);

    // Mark branchA removed & verify sync
    const markRemoved = await apiRequest(storeKey, "/v1/history/op", {
      body: { op: "mark_branch_removed", branch: branchA, removed_ms: Date.now() },
    });
    expect(markRemoved.status).toBe(200);

    const syncPage1 = await apiRequest(storeKey, "/v1/sync?after_seq=0&limit=3", {
      method: "GET",
    });
    expect(syncPage1.status).toBe(200);
    expect(syncPage1.json.reset_required).toBe(false);
    expect((syncPage1.json.entries as unknown[]).length).toBe(3);
    expect(syncPage1.json.has_more).toBe(true);

    // Snapshot gzip to R2 + compact changelog + verify snapshot GET stream + reset_required on stale seq
    const snapPost = await apiRequest(storeKey, "/v1/snapshot", {
      body: { compact: true },
    });
    expect(snapPost.status).toBe(200);
    expect((snapPost.json.snapshot_key as string).startsWith("ns-history/snapshots/")).toBe(true);
    const snapSeq = snapPost.json.snapshot_seq as number;
    expect(snapSeq).toBeGreaterThan(0);
    expect(snapPost.json.compacted_rows as number).toBeGreaterThan(0);

    // Verify stale sync triggers reset_required after compaction
    const staleSync = await apiRequest(storeKey, "/v1/sync?after_seq=0&limit=10", {
      method: "GET",
    });
    expect(staleSync.status).toBe(200);
    expect(staleSync.json.reset_required).toBe(true);
    expect(staleSync.json.min_seq as number).toBeLessThanOrEqual(snapSeq + 1);

    const snapGet = await apiRequest(storeKey, "/v1/snapshot", { method: "GET" });
    expect(snapGet.status).toBe(200);
    expect(snapGet.response.headers.get("Content-Type")).toBe("application/x-ndjson");
    const ndjson = snapGet.text;
    const lines = ndjson
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as { type: string; table?: string; row?: Record<string, unknown> });
    expect(lines[0].type).toBe("header");
    expect(lines[lines.length - 1].type).toBe("footer");
    expect(lines.some((l) => l.table === "layer_stack")).toBe(true);
    expect(lines.some((l) => l.table === "file_digest")).toBe(true);
  });

  it("handles mount_lease pinning, alarm-driven pack GC, orphan grace guard, and r2_prefix isolation", async () => {
    const storeA = "store-gc-alpha";
    const storeB = "store-gc-beta";
    await initStore(storeA, makeHex(0x44, 16), "prefix-alpha/");
    await initStore(storeB, makeHex(0x55, 16), "prefix-beta/");

    // Put R2 pack blobs keyed by their 64-hex digests
    const pack1ObjId = makeIdHex(401);
    const pack2ObjId = makeIdHex(402);
    const pack1Digest = makeIdHex(501);
    const pack2Digest = makeIdHex(502);
    const oldOrphanDigest = makeIdHex(598);
    const freshOrphanDigest = makeIdHex(599);
    const betaPackDigest = makeIdHex(503);

    await env.PACKS_BUCKET.put(`prefix-alpha/packs/${pack1Digest}`, new Uint8Array(128).fill(1));
    await env.PACKS_BUCKET.put(`prefix-alpha/packs/${pack2Digest}`, new Uint8Array(128).fill(2));
    await env.PACKS_BUCKET.put(`prefix-alpha/packs/${oldOrphanDigest}`, new Uint8Array(64).fill(9));
    await env.PACKS_BUCKET.put(`prefix-beta/packs/${betaPackDigest}`, new Uint8Array(128).fill(3));

    const resA = await apiRequest(storeA, "/v1/reserve", { body: { packs: 2 } });
    expect(resA.json.first_pack_id).toBe(1);

    const pubA = await apiRequest(storeA, "/v1/publish", {
      body: {
        packs: [
          {
            pack_id: 1,
            domain: 0,
            digest: pack1Digest,
            length: 128,
            directory_b64: makePackDirectoryB64(0, 128, 1),
          },
          {
            pack_id: 2,
            domain: 0,
            digest: pack2Digest,
            length: 128,
            directory_b64: makePackDirectoryB64(0, 128, 1),
          },
        ],
        objects: [
          {
            object_id: pack1ObjId,
            role: 1,
            canonical_length: 80,
            pack_id: 1,
            group_number: 0,
            record_number: 0,
            base: null,
          },
          {
            object_id: pack2ObjId,
            role: 1,
            canonical_length: 80,
            pack_id: 2,
            group_number: 0,
            record_number: 0,
            base: null,
          },
        ],
      },
    });
    expect(pubA.status).toBe(200);

    // Anchor pack1ObjId in live layer_stack history so it remains reachable after lease release;
    // pack2ObjId is unreferenced by history and only kept while mount-1 is held + within grace.
    const gcStackId = makeTaggedHex(0x31, 90, 17);
    const gcInitStack = await apiRequest(storeA, "/v1/history/op", {
      body: {
        op: "initialize_layerstack",
        stack: gcStackId,
        name: "gc-live-proj",
        scope: makeIdHex(91),
        profile: makeIdHex(92),
        genesis_root: pack1ObjId,
        logical: 0,
      },
    });
    expect(gcInitStack.status).toBe(200);

    // Pin pack2ObjId with an active mount_lease (60s TTL)
    const hbActive = await apiRequest(storeA, "/v1/lease/heartbeat", {
      body: {
        lease_id: "mount-1",
        machine: "macbook",
        holder: "pid-1",
        ttl_ms: 60_000,
        pinned_roots: [pack2ObjId],
      },
    });
    expect(hbActive.status).toBe(200);
    expect(hbActive.json.active).toBe(true);

    // Run 1 while mount-1 is active & orphan is within 500ms grace (pack 2 is pinned, so it doesn't enter pack_gc)
    const gcPinned = await apiRequest(storeA, "/v1/gc/run", {
      body: { grace_ms: 500 },
    });
    expect(gcPinned.status).toBe(200);

    const doStub = env.STORE_DO.get(env.STORE_DO.idFromName(storeA));
    while (await runDurableObjectAlarm(doStub)) {
      // drain stepped GC alarm steps
    }

    const status1 = await apiRequest(storeA, "/v1/gc/status", { method: "GET" });
    expect(status1.status).toBe(200);
    expect(status1.json.state).toBe("idle");
    expect(status1.json.swept_packs).toBe(0);
    expect(status1.json.orphan_swept).toBe(0);
    // Nothing swept while mount_lease is active and orphan is within 500ms grace
    expect(await env.PACKS_BUCKET.get(`prefix-alpha/packs/${pack1Digest}`)).not.toBeNull();
    expect(await env.PACKS_BUCKET.get(`prefix-alpha/packs/${pack2Digest}`)).not.toBeNull();
    expect(await env.PACKS_BUCKET.get(`prefix-alpha/packs/${oldOrphanDigest}`)).not.toBeNull();
    expect(await env.PACKS_BUCKET.get(`prefix-beta/packs/${betaPackDigest}`)).not.toBeNull();

    // Release lease so maxLeaseExp drops to 0, wait 180ms so oldOrphanDigest & pack2 exceed grace_ms=120,
    // and upload freshOrphanDigest right before GC to prove grace guard preserves fresh R2 objects.
    const rel = await apiRequest(storeA, "/v1/lease/heartbeat", {
      body: {
        lease_id: "mount-1",
        release: true,
      },
    });
    expect(rel.status).toBe(200);
    expect(rel.json.active).toBe(false);

    await new Promise((resolve) => setTimeout(resolve, 180));
    await env.PACKS_BUCKET.put(`prefix-alpha/packs/${freshOrphanDigest}`, new Uint8Array(64).fill(8));

    // Run 2: oldOrphanDigest (> 120ms old) is swept; pack 2 gets grace_until_ms = now + 120ms;
    // freshOrphanDigest (< 120ms old) is protected by orphan grace!
    const gcRun2 = await apiRequest(storeA, "/v1/gc/run", {
      body: { grace_ms: 120 },
    });
    expect(gcRun2.status).toBe(200);
    while (await runDurableObjectAlarm(doStub)) {
      // drain mark + sweep phases
    }

    const status2 = await apiRequest(storeA, "/v1/gc/status", { method: "GET" });
    expect(status2.json.state).toBe("idle");
    expect(status2.json.orphan_swept as number).toBeGreaterThanOrEqual(1);
    expect(await env.PACKS_BUCKET.get(`prefix-alpha/packs/${oldOrphanDigest}`)).toBeNull();
    expect(await env.PACKS_BUCKET.get(`prefix-alpha/packs/${freshOrphanDigest}`)).not.toBeNull();
    expect(await env.PACKS_BUCKET.get(`prefix-alpha/packs/${pack2Digest}`)).not.toBeNull();

    // Wait 180ms past pack 2 & freshOrphanDigest grace windows, upload brandNewOrphan (0ms old),
    // and run Run 3 to sweep pack 2 + freshOrphanDigest while preserving brandNewOrphan, pack 1, and Store B.
    const brandNewOrphanDigest = makeIdHex(600);
    await new Promise((resolve) => setTimeout(resolve, 180));
    await env.PACKS_BUCKET.put(`prefix-alpha/packs/${brandNewOrphanDigest}`, new Uint8Array(64).fill(7));

    const gcRun3 = await apiRequest(storeA, "/v1/gc/run", {
      body: { grace_ms: 120 },
    });
    expect(gcRun3.status).toBe(200);
    while (await runDurableObjectAlarm(doStub)) {
      // drain mark + sweep phases
    }

    const status3 = await apiRequest(storeA, "/v1/gc/status", { method: "GET" });
    expect(status3.json.state).toBe("idle");
    expect(status3.json.swept_packs as number).toBeGreaterThanOrEqual(1);
    expect(status3.json.orphan_swept as number).toBeGreaterThanOrEqual(1);

    expect(await env.PACKS_BUCKET.get(`prefix-alpha/packs/${pack1Digest}`)).not.toBeNull();
    expect(await env.PACKS_BUCKET.get(`prefix-alpha/packs/${brandNewOrphanDigest}`)).not.toBeNull();
    expect(await env.PACKS_BUCKET.get(`prefix-beta/packs/${betaPackDigest}`)).not.toBeNull();
    expect(await env.PACKS_BUCKET.get(`prefix-alpha/packs/${pack2Digest}`)).toBeNull();
    expect(await env.PACKS_BUCKET.get(`prefix-alpha/packs/${freshOrphanDigest}`)).toBeNull();
  });

  it("preserves full nested FilesystemRoot -> InodeBranch -> InodeLeaf(pooled) -> FileState -> ExtentLeaf -> Chunk(domain=1) graph during GC without dead_pack_ids and enforces FK cleanup on remove_layerstack", async () => {
    const storeKey = "store-gc-graph-closure";
    await initStore(storeKey, makeHex(0x88, 16), "graph-closure/");

    const hexToU8 = (hex: string): Uint8Array => {
      const out = new Uint8Array(hex.length / 2);
      for (let i = 0; i < out.length; i++) {
        out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
      }
      return out;
    };

    const wrapLfso = (value: Uint8Array): Uint8Array => {
      const out = new Uint8Array(13 + value.length);
      out.set([0x4c, 0x46, 0x53, 0x4f, 1], 0); // LFSO + kind=1
      const dv = new DataView(out.buffer);
      dv.setUint32(5, value.length + 4, false);
      dv.setUint32(9, value.length, false);
      out.set(value, 13);
      return out;
    };

    const buildPack = (version: 24 | 25, records: Uint8Array[]): { packBytes: Uint8Array; dirB64: string } => {
      let areaLen = 0;
      const ends: number[] = [];
      for (const r of records) {
        areaLen += r.length;
        ends.push(areaLen);
      }
      const groupBody = new Uint8Array(4 + 4 * records.length + areaLen);
      const gdv = new DataView(groupBody.buffer);
      gdv.setUint32(0, records.length, true);
      let pos = 4 + 4 * records.length;
      for (let i = 0; i < records.length; i++) {
        gdv.setUint32(4 + 4 * i, ends[i], true);
        groupBody.set(records[i], pos);
        pos += records[i].length;
      }

      const dirLen = 24 + 16; // 1 group sized
      const totalLen = dirLen + groupBody.length;
      const packBytes = new Uint8Array(totalLen);
      packBytes.set([0x4c, 0x46, 0x50, 0x41, 0x43, 0x4b, 0x00, 0x00], 0);
      const pdv = new DataView(packBytes.buffer);
      pdv.setUint32(8, version, true);
      pdv.setUint32(12, 1, true);
      pdv.setUint32(16, totalLen, true);
      pdv.setUint32(20, 0, true);
      pdv.setUint32(24, dirLen, true);
      pdv.setUint32(28, groupBody.length, true);
      pdv.setUint32(32, groupBody.length, true);
      pdv.setUint32(36, 0, true); // Raw
      packBytes.set(groupBody, dirLen);
      return {
        packBytes,
        dirB64: bytesToB64(packBytes.subarray(0, dirLen)),
      };
    };

    const fsRootId = makeIdHex(7001);
    const inodeBranchId = makeIdHex(7002);
    const inodeLeafId = makeIdHex(7003);
    const fileStateId = makeIdHex(7004);
    const extentLeafId = makeIdHex(7005);
    const liveChunkId = makeIdHex(7006);
    const deadChunkId = makeIdHex(7007);

    // 1. FilesystemRoot (role 10, LFS6FSR\0) -> inodeBranchId
    const fsRootVal = new Uint8Array(116);
    fsRootVal.set(new TextEncoder().encode("LFS6FSR\0"), 0);
    const fsRootDv = new DataView(fsRootVal.buffer);
    fsRootDv.setUint16(8, 1, false);
    fsRootVal[10] = 6;
    fsRootVal.set(
      hexToU8("d9bc397d578dab71b49f0816eb2d4f3bc5699cfd755addef915a303b35748ee0"),
      12,
    );
    fsRootVal.set(hexToU8(makeIdHex(7099)), 44);
    fsRootDv.setBigUint64(76, 1n, false);
    fsRootVal.set(hexToU8(inodeBranchId), 84);
    const fsRootCanon = wrapLfso(fsRootVal);

    // 2. InodeBranch (role 9, LFS6INT\0, role=8, level=1, count=2) -> inodeLeafId
    const inodeBranchVal = new Uint8Array(31 + 80);
    inodeBranchVal.set(new TextEncoder().encode("LFS6INT\0"), 0);
    const ibDv = new DataView(inodeBranchVal.buffer);
    ibDv.setUint16(8, 1, false);
    inodeBranchVal[10] = 8;
    inodeBranchVal[11] = 1;
    ibDv.setUint16(13, 2, false);
    ibDv.setBigUint64(15, 2n, false);
    ibDv.setBigUint64(23, 162n, false);
    ibDv.setBigUint64(31, 1n, false);
    inodeBranchVal.set(hexToU8(inodeLeafId), 31 + 8);
    ibDv.setBigUint64(71, 2n, false);
    inodeBranchVal.set(hexToU8(inodeLeafId), 71 + 8);
    const inodeBranchCanon = wrapLfso(inodeBranchVal);

    // 3. InodeLeaf (role 6, pooled physical body: 44B prefix + 1 row (serial=1, ordinal=1)) -> via inode_value_block -> fileStateId
    const inodeLeafPrefix = new Uint8Array(31);
    inodeLeafPrefix.set(new TextEncoder().encode("LFS6INT\0"), 0);
    const ilHdrDv = new DataView(inodeLeafPrefix.buffer);
    ilHdrDv.setUint16(8, 1, false);
    inodeLeafPrefix[10] = 7;
    ilHdrDv.setUint16(13, 1, false); // count = 1 row
    const ilCanonPrefix = wrapLfso(inodeLeafPrefix).subarray(0, 44);
    const ilPooledBody = new Uint8Array(44 + 12);
    ilPooledBody.set(ilCanonPrefix, 0);
    const ilRowDv = new DataView(ilPooledBody.buffer);
    ilRowDv.setBigUint64(44, 1n, false);
    ilRowDv.setUint32(44 + 8, 1, false); // ordinal 1

    // Encode inode_value_block format 1 for ordinal 1 (inline form pointing content_root = fileStateId)
    const ivContent = new Uint8Array(3 + 4 + 1 + 1 + 32 + 1 + 1 + 4);
    ivContent[0] = 1; // format
    ivContent[1] = 1; // count = 1
    ivContent[2] = 1; // modes = 1
    ivContent.set([0, 0, 0x01, 0xa4], 3); // portable mode 0o644
    let ivCur = 7;
    ivContent[ivCur++] = 0x81; // inline regular file
    ivContent[ivCur++] = 1; // ref_count = 1
    ivContent.set(hexToU8(fileStateId), ivCur);
    ivCur += 32;
    ivContent[ivCur++] = 0; // mode idx
    ivContent[ivCur++] = 0; // mtime delta zigzag 0
    // 4 bytes nanos stay 0
    const ivBlockBody = new Uint8Array(ivContent.length + 4);
    ivBlockBody.set(ivContent, 0);
    new DataView(ivBlockBody.buffer).setUint32(ivContent.length, wasmCrc32c(ivContent), true);

    // 4. FileState (role 5, LFS4MAP\0, tag=0x0a) -> extentLeafId
    const fsVal = new Uint8Array(93);
    fsVal.set(new TextEncoder().encode("LFS4MAP\0"), 0);
    const fsStateDv = new DataView(fsVal.buffer);
    fsStateDv.setUint16(8, 3, false);
    fsVal[10] = 0x0a;
    fsStateDv.setBigUint64(12, 8n, false);
    fsStateDv.setBigUint64(20, 1n, false);
    fsVal[28] = 0;
    fsVal.set(
      hexToU8("e99288f3bc4adea6901bcbb2b14c16f5f573c9cb436309a6cc73d51deb335a72"),
      29,
    );
    fsVal.set(hexToU8(extentLeafId), 61);
    const fsCanon = wrapLfso(fsVal);

    // 5. ExtentLeaf (role 3, LFS4MAP\0, tag=0x08) -> liveChunkId
    const exVal = new Uint8Array(31 + 40);
    exVal.set(new TextEncoder().encode("LFS4MAP\0"), 0);
    const exDv = new DataView(exVal.buffer);
    exDv.setUint16(8, 3, false);
    exVal[10] = 0x08;
    exDv.setUint16(13, 1, false);
    exDv.setBigUint64(15, 8n, false);
    exDv.setBigUint64(23, 1n, false);
    exVal.set(hexToU8(liveChunkId), 31);
    exDv.setUint32(31 + 36, 8, false);
    const exCanon = wrapLfso(exVal);

    // Build real LFPACKs across 4 packs (Pack 1 & 2 metadata, Pack 3 live domain=1 chunk, Pack 4 dead domain=1 chunk)
    const tagFull = (b: Uint8Array): Uint8Array => {
      const out = new Uint8Array(1 + b.length);
      out[0] = 0;
      out.set(b, 1);
      return out;
    };
    const chunkRec = (payload: Uint8Array): Uint8Array => {
      const out = new Uint8Array(5 + payload.length);
      out[0] = 2; // STORED_TAG
      new DataView(out.buffer).setUint32(1, payload.length, true);
      out.set(payload, 5);
      return out;
    };

    const p1 = buildPack(24, [tagFull(fsRootCanon), tagFull(inodeBranchCanon)]);
    const p2 = buildPack(24, [tagFull(ilPooledBody), tagFull(fsCanon), tagFull(exCanon)]);
    const p3 = buildPack(25, [chunkRec(new Uint8Array(16).fill(0xaa))]);
    const p4 = buildPack(25, [chunkRec(new Uint8Array(16).fill(0xbb))]);

    const d1 = makeIdHex(7101);
    const d2 = makeIdHex(7102);
    const d3 = makeIdHex(7103);
    const d4 = makeIdHex(7104);

    await env.PACKS_BUCKET.put(`graph-closure/packs/${d1}`, p1.packBytes);
    await env.PACKS_BUCKET.put(`graph-closure/packs/${d2}`, p2.packBytes);
    await env.PACKS_BUCKET.put(`graph-closure/packs/${d3}`, p3.packBytes);
    await env.PACKS_BUCKET.put(`graph-closure/packs/${d4}`, p4.packBytes);

    await apiRequest(storeKey, "/v1/reserve", { body: { packs: 4, ordinals: 2 } });
    const pub = await apiRequest(storeKey, "/v1/publish", {
      body: {
        packs: [
          { pack_id: 1, domain: 0, digest: d1, length: p1.packBytes.length, directory_b64: p1.dirB64 },
          { pack_id: 2, domain: 0, digest: d2, length: p2.packBytes.length, directory_b64: p2.dirB64 },
          { pack_id: 3, domain: 1, digest: d3, length: p3.packBytes.length, directory_b64: p3.dirB64 },
          { pack_id: 4, domain: 1, digest: d4, length: p4.packBytes.length, directory_b64: p4.dirB64 },
        ],
        objects: [
          { object_id: fsRootId, role: 10, canonical_length: fsRootCanon.length, pack_id: 1, group_number: 0, record_number: 0, base: null },
          { object_id: inodeBranchId, role: 9, canonical_length: inodeBranchCanon.length, pack_id: 1, group_number: 0, record_number: 1, base: null },
          { object_id: inodeLeafId, role: 6, canonical_length: 44 + 81, pack_id: 2, group_number: 0, record_number: 0, base: null },
          { object_id: fileStateId, role: 5, canonical_length: fsCanon.length, pack_id: 2, group_number: 0, record_number: 1, base: null },
          { object_id: extentLeafId, role: 3, canonical_length: exCanon.length, pack_id: 2, group_number: 0, record_number: 2, base: null },
          { object_id: liveChunkId, role: 2, canonical_length: 29 + 16, pack_id: 3, group_number: 0, record_number: 0, base: null },
          { object_id: deadChunkId, role: 2, canonical_length: 29 + 16, pack_id: 4, group_number: 0, record_number: 0, base: null },
        ],
        inode_values: [{ first_ordinal: 1, last_ordinal: 1, body_b64: bytesToB64(ivBlockBody) }],
      },
    });
    expect(pub.status).toBe(200);

    // Anchor ONLY fsRootId (Pack 1) in layer_stack
    const stackId = makeTaggedHex(0x31, 77, 17);
    const initStack = await apiRequest(storeKey, "/v1/history/op", {
      body: {
        op: "initialize_layerstack",
        stack: stackId,
        name: "graph-proj",
        scope: makeIdHex(7201),
        profile: makeIdHex(7202),
        genesis_root: fsRootId,
        logical: 0,
      },
    });
    expect(initStack.status).toBe(200);

    // Run GC WITHOUT dead_pack_ids -> must walk fsRoot -> inodeBranch -> inodeLeaf -> inode_value_block -> fileState -> extentLeaf -> liveChunk
    const gcRun = await apiRequest(storeKey, "/v1/gc/run", {
      body: { grace_ms: 0 },
    });
    expect(gcRun.status).toBe(200);

    const doStub = env.STORE_DO.get(env.STORE_DO.idFromName(storeKey));
    while (await runDurableObjectAlarm(doStub)) {
      // drain mark_history -> mark_objects -> mark_packs -> sweep_packs -> sweep_orphans
    }

    const status = await apiRequest(storeKey, "/v1/gc/status", { method: "GET" });
    expect(status.status).toBe(200);
    expect(status.json.state).toBe("idle");
    expect(status.json.swept_packs).toBe(1);

    // Live root Pack 1, nested metadata Pack 2, AND domain=1 payload Pack 3 MUST survive; dead Pack 4 is swept!
    expect(await env.PACKS_BUCKET.get(`graph-closure/packs/${d1}`)).not.toBeNull();
    expect(await env.PACKS_BUCKET.get(`graph-closure/packs/${d2}`)).not.toBeNull();
    expect(await env.PACKS_BUCKET.get(`graph-closure/packs/${d3}`)).not.toBeNull();
    expect(await env.PACKS_BUCKET.get(`graph-closure/packs/${d4}`)).toBeNull();

    // Verify remove_layerstack works cleanly under PRAGMA foreign_keys = ON
    const remStack = await apiRequest(storeKey, "/v1/history/op", {
      body: { op: "remove_layerstack", stack: stackId },
    });
    expect(remStack.status).toBe(200);
  });
});
