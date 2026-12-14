import { env } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import { blake3, Blake3Hasher, snapshotBindingDigest } from "../src/hash";
import { BIN_SNAPSHOT_END_MAGIC, BIN_SNAPSHOT_MAGIC, BinR2Uploader, MultipartPartBuffer } from "../src/snapshot_bin";
import { apiRequest, bytesToB64, initStore, makeHex, makeIdHex, makePackDirectoryB64, makeTaggedHex } from "./helpers";

describe("Compact binary snapshot (LFSNAP01) & cold inline sync", () => {
  it("matches full blake3() across boundary lengths in streaming Blake3Hasher", () => {
    for (const len of [0, 1, 63, 64, 65, 1023, 1024, 1025, 2048, 2049, 10_000]) {
      const input = new Uint8Array(len);
      for (let i = 0; i < len; i++) {
        input[i] = (i * 131 + 17) & 0xff;
      }
      const expected = blake3(input);
      const hasher = new Blake3Hasher();
      // Feed in irregular chunks to exercise partial chunk buffering
      let pos = 0;
      let step = 37;
      while (pos < input.length) {
        const end = Math.min(input.length, pos + step);
        hasher.update(input.subarray(pos, end));
        pos = end;
        step = ((step * 7) % 511) + 1;
      }
      const got = hasher.finalize();
      expect(Array.from(got)).toEqual(Array.from(expected));
    }
  });

  it("creates dual .ndjson.gz + .lfsnap snapshots, serves format=bin, and falls back when .lfsnap is absent", async () => {
    const storeKey = "store-bin-snap-test";
    const bindingKeyHex = makeHex(0x42, 32);
    await initStore(storeKey, bindingKeyHex, "bin-snap/");

    const stackId = makeTaggedHex(0x31, 1, 17);
    const branchId = makeTaggedHex(0x11, 2, 17);
    const genesisRoot = makeIdHex(10);
    const scope = makeIdHex(11);
    const profile = makeIdHex(12);

    expect(
      (
        await apiRequest(storeKey, "/v1/history/op", {
          body: {
            op: "initialize_layerstack",
            stack: stackId,
            name: "bin-proj",
            scope,
            profile,
            genesis_root: genesisRoot,
            logical: 50,
          },
        })
      ).status,
    ).toBe(200);
    const open0 = await apiRequest(storeKey, "/v1/open", {
      body: { binding_key: bindingKeyHex, cold_inline_sync: true },
    });
    expect(open0.status).toBe(200);
    // snapshot_seq == 0 && head_seq == 1 -> cold_inline_sync returns seq 1 inline
    const sync0 = open0.json.sync as { entries: Array<{ seq: number }>; has_more: boolean };
    expect(sync0.entries.map((e) => e.seq)).toEqual([1]);
    expect(sync0.has_more).toBe(false);

    const baseLayerId = (
      await apiRequest(storeKey, "/v1/open", { body: { binding_key: bindingKeyHex } })
    ).json.head_seq;
    expect(baseLayerId).toBe(1);

    const res = await apiRequest(storeKey, "/v1/reserve", { body: { packs: 1, ordinals: 20 } });
    expect(res.status).toBe(200);
    const pub = await apiRequest(storeKey, "/v1/publish", {
      body: {
        packs: [
          {
            pack_id: 1,
            domain: 0,
            digest: makeIdHex(90),
            length: 256,
            directory_b64: makePackDirectoryB64(0, 256, 1),
          },
        ],
        objects: [
          {
            object_id: makeIdHex(91),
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
            last_ordinal: 2,
            body_b64: bytesToB64(new Uint8Array(12).fill(0x7a)),
          },
        ],
        signatures: [],
      },
    });
    expect(pub.status).toBe(200);

    // Take snapshot -> writes both .ndjson.gz and .lfsnap
    const snap = await apiRequest(storeKey, "/v1/snapshot", { body: { compact: true } });
    expect(snap.status).toBe(200);
    const snapSeq = snap.json.snapshot_seq as number;
    const binKey = snap.json.bin_snapshot_key as string;
    expect(binKey).toBe(`bin-snap/snapshots/1/${snapSeq}.lfsnap`);
    expect(snap.json.bin_bytes as number).toBeGreaterThan(80);

    const binResp = await apiRequest(storeKey, "/v1/snapshot?format=bin", { method: "GET" });
    expect(binResp.status).toBe(200);
    expect(binResp.response.headers.get("Content-Type")).toContain(
      "application/vnd.layerfs.snapshot",
    );
    const binObj = await env.PACKS_BUCKET.get(binKey);
    expect(binObj).not.toBeNull();
    const raw = new Uint8Array(await binObj!.arrayBuffer());
    expect(Array.from(raw.subarray(0, 8))).toEqual(Array.from(BIN_SNAPSHOT_MAGIC));
    // Footer starts 8 + 1 + 8 + 8 + 32 = 57 bytes from end (1B tag + 8B end magic + 8B seq + 8B rows + 32B blake3)
    const footerStart = raw.length - 57;
    expect(raw[footerStart]).toBe(0x03);
    expect(Array.from(raw.subarray(footerStart + 1, footerStart + 9))).toEqual(
      Array.from(BIN_SNAPSHOT_END_MAGIC),
    );
    const expectedHash = blake3(raw.subarray(0, footerStart));
    expect(Array.from(raw.subarray(raw.length - 32))).toEqual(Array.from(expectedHash));

    // Verify binding digest helper produces 32 bytes
    const bd = snapshotBindingDigest(new Uint8Array(32).fill(0x42));
    expect(bd.length).toBe(32);

    // Invalid format rejected with 400
    const badFmt = await apiRequest(storeKey, "/v1/snapshot?format=xml", { method: "GET" });
    expect(badFmt.status).toBe(400);

    // Cold open at snapshot_seq == head_seq omits sync; after another reserve, cold_inline_sync returns delta from snapshot_seq
    const openAtSnap = await apiRequest(storeKey, "/v1/open", {
      body: { binding_key: bindingKeyHex, cold_inline_sync: true },
    });
    expect("sync" in openAtSnap.json).toBe(false);

    expect((await apiRequest(storeKey, "/v1/reserve", { body: { packs: 1 } })).status).toBe(200);
    const openPostSnap = await apiRequest(storeKey, "/v1/open", {
      body: { binding_key: bindingKeyHex, cold_inline_sync: true },
    });
    const postSync = openPostSnap.json.sync as { entries: Array<{ seq: number }>; reset_required: boolean };
    expect(postSync.reset_required).toBe(false);
    expect(postSync.entries.map((e) => e.seq)).toEqual([snapSeq + 1]);

    // Delete .lfsnap from R2 (simulating legacy snapshot) -> format=bin gracefully falls back to NDJSON
    await env.PACKS_BUCKET.delete(binKey);
    const fallbackResp = await apiRequest(storeKey, "/v1/snapshot?format=bin", { method: "GET" });
    expect(fallbackResp.status).toBe(200);
    expect(fallbackResp.response.headers.get("Content-Type")).toBe("application/x-ndjson");
    expect(fallbackResp.text).toContain(`"snapshot_seq":${snapSeq}`);
    expect(branchId.length).toBe(34);
  });

  it("splits oversized 0x02 binary batch frames above 1 MiB while preserving LFSEND01 integrity", async () => {
    const storeKey = "store-bin-batch-split";
    await initStore(storeKey, makeHex(0x43, 32), "bin-split/");
    const res = await apiRequest(storeKey, "/v1/reserve", { body: { packs: 3, ordinals: 1 } });
    expect(res.status).toBe(200);

    // 3 domain=1 singleton packs with 520 KiB directories (~1.56 MiB > 1 MiB BIN_BATCH_TARGET_BYTES).
    const hdrRaw = Uint8Array.from(atob(makePackDirectoryB64(1, 520 * 1024, 1)), (c) => c.charCodeAt(0));
    const bigDir = new Uint8Array(520 * 1024);
    bigDir.set(hdrRaw, 0);
    new DataView(bigDir.buffer).setUint32(8, 16, true); // SINGLETON_VERSIONS
    const bigDirB64 = bytesToB64(bigDir);
    const pub = await apiRequest(storeKey, "/v1/publish", {
      body: {
        packs: [1, 2, 3].map((id) => ({
          pack_id: id,
          domain: 1,
          digest: makeIdHex(100 + id),
          length: 520 * 1024,
          directory_b64: bigDirB64,
        })),
        objects: [],
        inode_values: [],
        signatures: [],
      },
    });
    expect(pub.status).toBe(200);

    const snap = await apiRequest(storeKey, "/v1/snapshot", { body: { compact: true } });
    expect(snap.status).toBe(200);
    const binObj = await env.PACKS_BUCKET.get(snap.json.bin_snapshot_key as string);
    expect(binObj).not.toBeNull();
    const raw = new Uint8Array(await binObj!.arrayBuffer());

    // Walk frames: 8B magic + 0x01 + 4B schemaVersion + 32B catalogId + 8B inc + 8B seq + varint(r2Prefix) + 32B bindingDigest.
    expect(Array.from(raw.subarray(0, 8))).toEqual(Array.from(BIN_SNAPSHOT_MAGIC));
    expect(raw[8]).toBe(0x01);
    const dv = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    let pos = 8 + 1 + 4 + 32 + 8 + 8;
    let prefixLen = 0;
    let shift = 0;
    while (true) {
      const b = raw[pos++];
      prefixLen |= (b & 0x7f) << shift;
      if ((b & 0x80) === 0) break;
      shift += 7;
    }
    pos += prefixLen + 32; // prefix + bindingDigest

    let packBatches = 0;
    let packRows = 0;
    while (pos < raw.length) {
      const tag = raw[pos++];
      if (tag === 0x03) {
        pos += 8 + 8 + 8;
        const ftrHash = raw.subarray(pos, pos + 32);
        const computed = blake3(raw.subarray(0, pos - (1 + 8 + 8 + 8)));
        expect(Array.from(ftrHash)).toEqual(Array.from(computed));
        pos += 32;
        break;
      }
      expect(tag).toBe(0x02);
      const tableId = raw[pos++];
      const rowsInBatch = dv.getUint32(pos, true);
      const payloadLen = dv.getUint32(pos + 4, true);
      pos += 8 + payloadLen;
      if (tableId === 4) {
        packBatches += 1;
        packRows += rowsInBatch;
      }
    }
    expect(pos).toBe(raw.length);
    expect(packRows).toBe(3);
    expect(packBatches).toBeGreaterThanOrEqual(2);
  });

  it("uploads exact fixed-size non-trailing R2 multipart parts across 3+ parts", async () => {
    const partSize = 1024;
    const uploaded: Uint8Array[] = [];
    let completed = false;
    let putCalls = 0;

    const mockBucket = {
      put: async () => {
        putCalls += 1;
        throw new Error("put must not be called for multipart size");
      },
      createMultipartUpload: async () => ({
        uploadPart: async (partNumber: number, value: ArrayBuffer | ArrayBufferView | ReadableStream) => {
          expect(partNumber).toBe(uploaded.length + 1);
          const view = ArrayBuffer.isView(value)
            ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
            : new Uint8Array(value as ArrayBuffer);
          uploaded.push(view.slice());
          return { partNumber, etag: `etag-${partNumber}` };
        },
        complete: async (parts: R2UploadedPart[]) => {
          expect(parts.length).toBe(uploaded.length);
          completed = true;
          return {} as R2Object;
        },
        abort: async () => {},
      }),
    } as unknown as R2Bucket;

    const uploader = new BinR2Uploader(mockBucket, "snap.lfsnap", {}, partSize);
    const chunks = [
      new Uint8Array(700).fill(0x11),
      new Uint8Array(1500).fill(0x22), // spans part 1 boundary and fills part 2
      new Uint8Array(400).fill(0x33),  // pushes past 2 * 1024 (2600 + 57B footer = 2657B -> 3 parts)
    ];
    for (const c of chunks) {
      await uploader.writeHashed(c);
    }
    const total = await uploader.finish(7, 42);
    expect(completed).toBe(true);
    expect(putCalls).toBe(0);
    expect(total).toBe(2600 + 57);
    expect(uploaded.length).toBe(3);
    // All non-trailing parts MUST match partSize identically (R2 InvalidPart invariant).
    expect(uploaded[0].byteLength).toBe(partSize);
    expect(uploaded[1].byteLength).toBe(partSize);
    expect(uploaded[2].byteLength).toBe(2657 - 2 * partSize);

    // Reassemble uploaded parts and verify raw payload + BLAKE3 LFSEND01 footer.
    const reassembled = new Uint8Array(total);
    let off = 0;
    for (const p of uploaded) {
      reassembled.set(p, off);
      off += p.byteLength;
    }
    expect(Array.from(reassembled.subarray(0, 700))).toEqual(Array.from(chunks[0]));
    expect(Array.from(reassembled.subarray(700, 2200))).toEqual(Array.from(chunks[1]));
    expect(Array.from(reassembled.subarray(2200, 2600))).toEqual(Array.from(chunks[2]));
    expect(reassembled[2600]).toBe(0x03);
    expect(Array.from(reassembled.subarray(2601, 2609))).toEqual(Array.from(BIN_SNAPSHOT_END_MAGIC));
    const expectedHash = blake3(reassembled.subarray(0, 2600));
    expect(Array.from(reassembled.subarray(total - 32))).toEqual(Array.from(expectedHash));

    // Also verify MultipartPartBuffer directly with an exact-multiple payload (no empty tail part).
    const exactParts: Uint8Array[] = [];
    const exactBucket = {
      put: async () => {
        throw new Error("put must not be called");
      },
      createMultipartUpload: async () => ({
        uploadPart: async (partNumber: number, value: ArrayBuffer | ArrayBufferView) => {
          const v = ArrayBuffer.isView(value)
            ? new Uint8Array(value.buffer, value.byteOffset, value.byteLength)
            : new Uint8Array(value);
          exactParts.push(v.slice());
          return { partNumber, etag: `e-${partNumber}` };
        },
        complete: async () => ({} as R2Object),
        abort: async () => {},
      }),
    } as unknown as R2Bucket;
    const mpb = new MultipartPartBuffer(exactBucket, "snap.ndjson.gz", {}, 512);
    await mpb.write(new Uint8Array(1024).fill(0x55));
    await mpb.write(new Uint8Array(512).fill(0x66));
    expect(await mpb.finish()).toBe(1536);
    expect(exactParts.map((p) => p.byteLength)).toEqual([512, 512, 512]);
  });
});
