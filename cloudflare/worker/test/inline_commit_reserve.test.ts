import { env, SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import {
  INLINE_PACK_MAX_BYTES,
  MAX_INLINE_PACK_COUNT,
} from "../src/commit_inline";
import { bytesToHex } from "../src/types";
import {
  apiRequest,
  bytesToB64,
  initStore,
  makeHex,
  makeIdHex,
  makePackDirectoryB64,
  makeTaggedHex,
  TEST_TOKEN,
} from "./helpers";

async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const buf = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buf).set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", buf);
  return bytesToHex(new Uint8Array(digest));
}

function encodeInlineFrame(
  jsonBody: Record<string, unknown>,
  packs: Uint8Array[],
  trailingGarbage = 0,
): Uint8Array {
  const jsonBytes = new TextEncoder().encode(JSON.stringify(jsonBody));
  const packLen = packs.reduce((sum, p) => sum + p.byteLength, 0);
  const out = new Uint8Array(4 + jsonBytes.byteLength + packLen + trailingGarbage);
  const view = new DataView(out.buffer);
  view.setUint32(0, jsonBytes.byteLength, false);
  out.set(jsonBytes, 4);
  let off = 4 + jsonBytes.byteLength;
  for (const p of packs) {
    out.set(p, off);
    off += p.byteLength;
  }
  return out;
}

async function sendInline(
  storeKey: string,
  frame: Uint8Array,
): Promise<{ status: number; json: Record<string, unknown> }> {
  const url = `https://worker.test/stores/${encodeURIComponent(storeKey)}/v1/commit/fused-inline`;
  const resp = await SELF.fetch(url, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${TEST_TOKEN}`,
      "Content-Type": "application/octet-stream",
    },
    body: frame,
  });
  const json = (await resp.json()) as Record<string, unknown>;
  return { status: resp.status, json };
}

async function initBranch(
  storeKey: string,
  stackId: string,
  branchId: string,
  genesisRoot: string,
  scope: string,
  profile: string,
): Promise<{ layerId: string }> {
  const initStack = await apiRequest(storeKey, "/v1/history/op", {
    body: {
      op: "initialize_layerstack",
      catalog_incarnation: 1,
      stack: stackId,
      name: "proj-inline",
      scope,
      profile,
      genesis_root: genesisRoot,
      logical: 0,
    },
  });
  expect(initStack.status).toBe(200);
  const stackRes = initStack.json.result as { stack: { head_layer: string } };
  const layerId = stackRes.stack.head_layer;
  const fork = await apiRequest(storeKey, "/v1/history/op", {
    body: {
      op: "fork",
      catalog_incarnation: 1,
      stack: stackId,
      branch: branchId,
      name: "main",
      source: { kind: "layer", layer: layerId },
    },
  });
  expect(fork.status).toBe(200);
  return { layerId };
}

function makePackBytes(seed: number, length: number): Uint8Array {
  const buf = new Uint8Array(length);
  const dirB64 = makePackDirectoryB64(0, length, 1);
  const dirRaw = Uint8Array.from(atob(dirB64), (c) => c.charCodeAt(0));
  for (let i = 0; i < length; i++) {
    buf[i] = (seed * 17 + i) & 0xff;
  }
  buf.set(dirRaw, 0);
  return buf;
}

describe("inline fused commit, /v1/open lease+reserve, and commit/fused reserve refill", () => {
  it("advertises capabilities and handles inline lease + reserve on POST /v1/open", async () => {
    const storeKey = "store-open-lease-reserve";
    const bindingKey = makeHex(0x5a, 32);
    await initStore(storeKey, bindingKey, `stores/${storeKey}/`);

    const openRes = await apiRequest(storeKey, "/v1/open", {
      body: {
        binding_key: bindingKey,
        r2_prefix: `stores/${storeKey}/`,
        schema_version: 1,
        cold_inline_sync: true,
        sync_limit: 256,
        lease: {
          lease_id: "lease-open-1",
          machine: "box-1",
          holder: "pid-42",
          ttl_ms: 300_000,
          pinned_roots: [],
        },
        reserve: {
          packs: 4096,
          ordinals: 16384,
        },
      },
    });
    expect(openRes.status).toBe(200);
    expect(openRes.json.capabilities).toEqual({
      commit_fused_inline: true,
      inline_pack_max_bytes: INLINE_PACK_MAX_BYTES,
    });
    const lease = openRes.json.lease as {
      lease_id: string;
      active: boolean;
      expires_ms: number;
    };
    expect(lease.lease_id).toBe("lease-open-1");
    expect(lease.active).toBe(true);
    expect(lease.expires_ms).toBeGreaterThan(0);

    expect(openRes.json.reserved).toEqual({
      first_pack_id: 1,
      packs: 4096,
      first_ordinal: 1,
      ordinals: 16384,
    });
    const policy = openRes.json.store_policy as {
      next_pack_id: number;
      next_ordinal: number;
    };
    expect(policy.next_pack_id).toBe(4097);
    expect(policy.next_ordinal).toBe(16385);
    expect(openRes.json.head_seq).toBe(1);

    const sync = openRes.json.sync as {
      reset_required: boolean;
      entries: Array<{ seq: number; kind: string }>;
      has_more: boolean;
    };
    expect(sync.reset_required).toBe(false);
    expect(sync.has_more).toBe(false);
    expect(sync.entries.map((e) => e.kind)).toEqual(["reserve"]);
    expect(sync.entries[0].seq).toBe(1);

    const gcStatus = await apiRequest(storeKey, "/v1/gc/status", { method: "GET" });
    expect(gcStatus.status).toBe(200);
    expect(gcStatus.json.active_leases).toBe(1);
  });

  it("uploads inline packs to R2, commits fused with release_lane and reserve refill", async () => {
    const storeKey = "store-fused-inline-happy";
    const bindingKey = makeHex(0x6b, 32);
    const r2Prefix = `stores/${storeKey}/`;
    await initStore(storeKey, bindingKey, r2Prefix);

    const stackId = makeTaggedHex(0x31, 10, 17);
    const branchId = makeTaggedHex(0x11, 11, 17);
    const genesisRoot = makeIdHex(101);
    const nextRoot = makeIdHex(102);
    const scope = makeIdHex(103);
    const profile = makeIdHex(104);
    const { layerId } = await initBranch(
      storeKey,
      stackId,
      branchId,
      genesisRoot,
      scope,
      profile,
    );

    const hold = await apiRequest(storeKey, "/v1/lane/hold", {
      body: {
        holder_nonce: makeHex(0x11, 16),
        ttl_ms: 30_000,
        catalog_incarnation: 1,
        reserve: { packs: 4096, ordinals: 16384 },
      },
    });
    expect(hold.status).toBe(200);
    const laneToken = hold.json.owner_token as string;
    expect(hold.json.reserved).toEqual({
      first_pack_id: 1,
      packs: 4096,
      first_ordinal: 1,
      ordinals: 16384,
    });

    const pack0 = makePackBytes(1, 128);
    const pack1 = makePackBytes(2, 160);
    const digest0 = await sha256Hex(pack0);
    const digest1 = await sha256Hex(pack1);
    const obj0 = makeIdHex(201);
    const obj1 = makeIdHex(202);

    const body = {
      catalog_incarnation: 1,
      branch: branchId,
      expected_head: null,
      expected_base: layerId,
      expected_root: genesisRoot,
      candidate_root: nextRoot,
      profile,
      scope,
      second_parent: null,
      required_head: null,
      force: false,
      lane_token: laneToken,
      release_lane: true,
      reserve: { packs: 4096, ordinals: 16384 },
      meta: {
        via: 1,
        message: "inline commit",
        attempt: makeHex(0x91, 16),
        lww_b64: bytesToB64(new Uint8Array(0)),
        logical: 100,
        new_canonical: 100,
        new_stored: 288,
        new_metadata: 0,
      },
      tail: {
        packs: [
          {
            pack_id: 1,
            domain: 0,
            digest: digest0,
            length: pack0.byteLength,
            directory_b64: bytesToB64(pack0.subarray(0, 40)),
          },
          {
            pack_id: 2,
            domain: 0,
            digest: digest1,
            length: pack1.byteLength,
            directory_b64: bytesToB64(pack1.subarray(0, 40)),
          },
        ],
        objects: [
          {
            object_id: obj0,
            role: 1,
            canonical_length: 64,
            pack_id: 1,
            group_number: 0,
            record_number: 0,
            base: null,
          },
          {
            object_id: obj1,
            role: 1,
            canonical_length: 36,
            pack_id: 2,
            group_number: 0,
            record_number: 0,
            base: null,
          },
        ],
        inode_values: [],
        signatures: [],
      },
      inline_packs: [
        { digest: digest0, length: pack0.byteLength },
        { digest: digest1, length: pack1.byteLength },
      ],
      binding_hint_blocks: [],
    };

    const res = await sendInline(storeKey, encodeInlineFrame(body, [pack0, pack1]));
    expect(res.status).toBe(200);
    expect(res.json.outcome).toBe("committed");
    expect(res.json.lane_released).toBe(true);
    expect(res.json.reserved).toEqual({
      first_pack_id: 4097,
      packs: 4096,
      first_ordinal: 16385,
      ordinals: 16384,
    });
    const changes = res.json.change_entries as Array<{ seq: number; kind: string }>;
    expect(changes.map((c) => c.kind)).toEqual(["commit_fused", "reserve"]);
    expect(changes[1].seq).toBe(changes[0].seq + 1);
    expect(res.json.head_seq).toBe(changes[1].seq);

    // Verify packs landed in R2 at exact keys and bytes.
    const r2Obj0 = await env.PACKS_BUCKET.get(`${r2Prefix}packs/${digest0}`);
    const r2Obj1 = await env.PACKS_BUCKET.get(`${r2Prefix}packs/${digest1}`);
    expect(r2Obj0).not.toBeNull();
    expect(r2Obj1).not.toBeNull();
    expect(new Uint8Array(await r2Obj0!.arrayBuffer())).toEqual(pack0);
    expect(new Uint8Array(await r2Obj1!.arrayBuffer())).toEqual(pack1);

    // Subsequent reserve refill via regular /v1/commit/fused also works.
    const commitId = res.json.commit_id as string;
    const followUp = await apiRequest(storeKey, "/v1/commit/fused", {
      body: {
        catalog_incarnation: 1,
        branch: branchId,
        expected_head: commitId,
        expected_base: layerId,
        expected_root: nextRoot,
        candidate_root: makeIdHex(109),
        profile,
        scope,
        force: false,
        reserve: { packs: 4096, ordinals: 16384 },
        meta: {
          via: 1,
          message: "followup reserve",
          attempt: makeHex(0x92, 16),
          lww_b64: bytesToB64(new Uint8Array(0)),
          logical: 10,
          new_canonical: 10,
          new_stored: 10,
          new_metadata: 0,
        },
        tail: null,
        binding_hint_blocks: [],
      },
    });
    expect(followUp.status).toBe(200);
    expect(followUp.json.reserved).toEqual({
      first_pack_id: 8193,
      packs: 4096,
      first_ordinal: 32769,
      ordinals: 16384,
    });
  });

  it("rejects digest mismatch, >2 MiB inline payload, and malformed inline frames", async () => {
    const storeKey = "store-fused-inline-reject";
    const bindingKey = makeHex(0x7c, 32);
    const r2Prefix = `stores/${storeKey}/`;
    await initStore(storeKey, bindingKey, r2Prefix);

    const stackId = makeTaggedHex(0x31, 20, 17);
    const branchId = makeTaggedHex(0x11, 21, 17);
    const genesisRoot = makeIdHex(210);
    const scope = makeIdHex(211);
    const profile = makeIdHex(212);
    const { layerId } = await initBranch(
      storeKey,
      stackId,
      branchId,
      genesisRoot,
      scope,
      profile,
    );

    const baseBody = (attemptByte: number) => ({
      catalog_incarnation: 1,
      branch: branchId,
      expected_head: null,
      expected_base: layerId,
      expected_root: genesisRoot,
      candidate_root: makeIdHex(220),
      profile,
      scope,
      force: false,
      meta: {
        via: 1,
        attempt: makeHex(attemptByte, 16),
        lww_b64: bytesToB64(new Uint8Array(0)),
        logical: 0,
        new_canonical: 0,
        new_stored: 0,
        new_metadata: 0,
      },
      tail: null,
      binding_hint_blocks: [],
    });

    // 1. Digest mismatch rejected (400 integrity) and nothing stored.
    const pack = makePackBytes(9, 128);
    const wrongDigest = makeIdHex(0xee);
    const mismatch = await sendInline(
      storeKey,
      encodeInlineFrame(
        {
          ...baseBody(0x51),
          tail: {
            packs: [
              {
                pack_id: 1,
                domain: 0,
                digest: wrongDigest,
                length: pack.byteLength,
                directory_b64: bytesToB64(pack.subarray(0, 40)),
              },
            ],
            objects: [],
            inode_values: [],
            signatures: [],
          },
          inline_packs: [{ digest: wrongDigest, length: pack.byteLength }],
        },
        [pack],
      ),
    );
    expect(mismatch.status).toBe(400);
    expect((mismatch.json.error as { code: string }).code).toBe("integrity");
    expect(await env.PACKS_BUCKET.get(`${r2Prefix}packs/${wrongDigest}`)).toBeNull();

    // 2. > 2 MiB inline pack total rejected (413 inline_too_large).
    const oversizeLen = INLINE_PACK_MAX_BYTES + 1;
    const oversizeFrame = encodeInlineFrame(
      {
        ...baseBody(0x52),
        inline_packs: [{ digest: makeIdHex(0xaa), length: oversizeLen }],
      },
      [],
    );
    const oversize = await sendInline(storeKey, oversizeFrame);
    expect(oversize.status).toBe(413);
    expect((oversize.json.error as { code: string }).code).toBe("inline_too_large");

    // 3. Trailing byte mismatch rejected (400 invalid_input).
    const trailing = await sendInline(
      storeKey,
      encodeInlineFrame(
        {
          ...baseBody(0x53),
          inline_packs: [],
        },
        [],
        4,
      ),
    );
    expect(trailing.status).toBe(400);

    // 4. Too many inline packs rejected (400 invalid_input).
    const manyPacks = Array.from({ length: MAX_INLINE_PACK_COUNT + 1 }, (_, i) => ({
      digest: makeIdHex(i + 1),
      length: 0,
    }));
    const tooMany = await sendInline(
      storeKey,
      encodeInlineFrame(
        {
          ...baseBody(0x54),
          inline_packs: manyPacks,
        },
        [],
      ),
    );
    expect(tooMany.status).toBe(400);

    // 5. Invalid hex digest rejected (400 invalid_input).
    const badDigest = await sendInline(
      storeKey,
      encodeInlineFrame(
        {
          ...baseBody(0x55),
          inline_packs: [{ digest: "not-hex", length: 0 }],
        },
        [],
      ),
    );
    expect(badDigest.status).toBe(400);

    // 6. json_len === 0 rejected (400 invalid_input).
    const zeroLen = new Uint8Array(4);
    const zeroResp = await sendInline(storeKey, zeroLen);
    expect(zeroResp.status).toBe(400);

    // 7. Unreferenced inline_packs rejected (400 invalid_input) and nothing stored in R2.
    const orphanPack = makePackBytes(12, 128);
    const orphanDigest = await sha256Hex(orphanPack);
    const unrefNoTail = await sendInline(
      storeKey,
      encodeInlineFrame(
        {
          ...baseBody(0x56),
          inline_packs: [{ digest: orphanDigest, length: orphanPack.byteLength }],
        },
        [orphanPack],
      ),
    );
    expect(unrefNoTail.status).toBe(400);
    expect((unrefNoTail.json.error as { code: string }).code).toBe("invalid_input");
    expect(await env.PACKS_BUCKET.get(`${r2Prefix}packs/${orphanDigest}`)).toBeNull();

    const otherPack = makePackBytes(13, 128);
    const otherDigest = await sha256Hex(otherPack);
    const unrefMismatchTail = await sendInline(
      storeKey,
      encodeInlineFrame(
        {
          ...baseBody(0x57),
          tail: {
            packs: [
              {
                pack_id: 1,
                domain: 0,
                digest: otherDigest,
                length: otherPack.byteLength,
                directory_b64: bytesToB64(otherPack.subarray(0, 40)),
              },
            ],
            objects: [],
            inode_values: [],
            signatures: [],
          },
          inline_packs: [{ digest: orphanDigest, length: orphanPack.byteLength }],
        },
        [orphanPack],
      ),
    );
    expect(unrefMismatchTail.status).toBe(400);
    expect((unrefMismatchTail.json.error as { code: string }).code).toBe("invalid_input");
    expect(await env.PACKS_BUCKET.get(`${r2Prefix}packs/${orphanDigest}`)).toBeNull();
  });

  it("rejects reserve and lease on POST /v1/open when discover is true", async () => {
    const storeKey = "store-open-discover-reject";
    const bindingKey = makeHex(0x8d, 32);
    await initStore(storeKey, bindingKey, `stores/${storeKey}/`);

    const withReserve = await apiRequest(storeKey, "/v1/open", {
      body: {
        discover: true,
        reserve: { packs: 4096, ordinals: 16384 },
      },
    });
    expect(withReserve.status).toBe(400);
    expect((withReserve.json.error as { code: string }).code).toBe("invalid_input");

    const withLease = await apiRequest(storeKey, "/v1/open", {
      body: {
        discover: true,
        lease: {
          lease_id: "lease-bad",
          machine: "box-1",
          holder: "pid-1",
          ttl_ms: 60_000,
          pinned_roots: [],
        },
      },
    });
    expect(withLease.status).toBe(400);
    expect((withLease.json.error as { code: string }).code).toBe("invalid_input");

    const gcStatus = await apiRequest(storeKey, "/v1/gc/status", { method: "GET" });
    expect(gcStatus.status).toBe(200);
    expect(gcStatus.json.active_leases).toBe(0);
    const plainDiscover = await apiRequest(storeKey, "/v1/open", {
      body: { discover: true },
    });
    expect(plainDiscover.status).toBe(200);
    const policy = plainDiscover.json.store_policy as {
      next_pack_id: number;
      next_ordinal: number;
    };
    expect(policy.next_pack_id).toBe(1);
    expect(policy.next_ordinal).toBe(1);
  });
});
