import {
  wasmBlake3,
  wasmBlake3Keyed,
  WasmCommitIdentityInput,
  wasmDeriveCatalogId,
  wasmDeriveCommitId,
  wasmDeriveLayerId,
  wasmDeriveTraceKey,
} from "./wasm";

export type CommitIdentityInput = WasmCommitIdentityInput;

const TAG_SNAP_BINDING_V1 = new TextEncoder().encode("layerfs/snapshot/binding/v1\0");

const IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const MSG_PERMUTATION = [
  2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8,
];

const CHUNK_LEN = 1024;
const BLOCK_LEN = 64;
const CHUNK_START = 1;
const CHUNK_END = 2;
const PARENT = 4;
const ROOT = 8;

function rotr(x: number, n: number): number {
  return (x >>> n) | (x << (32 - n));
}

function g(
  state: Uint32Array,
  a: number,
  b: number,
  c: number,
  d: number,
  mx: number,
  my: number,
): void {
  state[a] = (state[a] + state[b] + mx) >>> 0;
  state[d] = rotr(state[d] ^ state[a], 16);
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotr(state[b] ^ state[c], 12);
  state[a] = (state[a] + state[b] + my) >>> 0;
  state[d] = rotr(state[d] ^ state[a], 8);
  state[c] = (state[c] + state[d]) >>> 0;
  state[b] = rotr(state[b] ^ state[c], 7);
}

function round(state: Uint32Array, m: Uint32Array): void {
  g(state, 0, 4, 8, 12, m[0], m[1]);
  g(state, 1, 5, 9, 13, m[2], m[3]);
  g(state, 2, 6, 10, 14, m[4], m[5]);
  g(state, 3, 7, 11, 15, m[6], m[7]);
  g(state, 0, 5, 10, 15, m[8], m[9]);
  g(state, 1, 6, 11, 12, m[10], m[11]);
  g(state, 2, 7, 8, 13, m[12], m[13]);
  g(state, 3, 4, 9, 14, m[14], m[15]);
}

function wordsToBytes(words: Uint32Array, byteLen: number): Uint8Array {
  const out = new Uint8Array(byteLen);
  for (let i = 0; i < byteLen; i++) {
    out[i] = (words[i >>> 2] >>> ((i & 3) * 8)) & 0xff;
  }
  return out;
}

export function blake3(input: Uint8Array): Uint8Array {
  return wasmBlake3(input);
}

export function blake3Keyed(key: Uint8Array, input: Uint8Array): Uint8Array {
  return wasmBlake3Keyed(key, input);
}

export function deriveCatalogId(bindingKey: Uint8Array): Uint8Array {
  return wasmDeriveCatalogId(bindingKey);
}

export function snapshotBindingDigest(bindingKey: Uint8Array): Uint8Array {
  const combined = new Uint8Array(TAG_SNAP_BINDING_V1.byteLength + bindingKey.byteLength);
  combined.set(TAG_SNAP_BINDING_V1, 0);
  combined.set(bindingKey, TAG_SNAP_BINDING_V1.byteLength);
  return wasmBlake3(combined);
}

/** Streaming incremental BLAKE3 hasher using O(log N) chaining-value stack and zero per-block heap allocations. */
export class Blake3Hasher {
  private readonly chunkBuf = new Uint8Array(CHUNK_LEN);
  private chunkLen = 0;
  private chunkCounter = 0n;
  private readonly cvStack: Uint32Array[] = [];
  private readonly workCv = new Uint32Array(8);
  private readonly workState = new Uint32Array(16);
  private readonly workM = new Uint32Array(16);
  private readonly workPerm = new Uint32Array(16);
  private readonly workBlock = new Uint32Array(16);

  private compressInto(
    cv: Uint32Array,
    blockWords: Uint32Array,
    counter: bigint,
    blockLen: number,
    flags: number,
  ): void {
    const s = this.workState;
    s.set(cv.subarray(0, 8), 0);
    s.set(IV.subarray(0, 4), 8);
    s[12] = Number(counter & 0xffffffffn);
    s[13] = Number((counter >> 32n) & 0xffffffffn);
    s[14] = blockLen >>> 0;
    s[15] = flags >>> 0;

    const m = this.workM;
    m.set(blockWords);
    const perm = this.workPerm;
    for (let r = 0; r < 7; r++) {
      round(s, m);
      if (r < 6) {
        perm.set(m);
        for (let i = 0; i < 16; i++) {
          m[i] = perm[MSG_PERMUTATION[i]];
        }
      }
    }
    for (let i = 0; i < 8; i++) {
      s[i] = (s[i] ^ s[i + 8]) >>> 0;
      s[i + 8] = (s[i + 8] ^ cv[i]) >>> 0;
    }
  }

  private hashChunkInto(len: number, finalizeRoot: boolean): void {
    this.workCv.set(IV);
    let pos = 0;
    let blocks = 0;
    if (len === 0) {
      this.workBlock.fill(0);
      this.compressInto(
        this.workCv,
        this.workBlock,
        this.chunkCounter,
        0,
        CHUNK_START | CHUNK_END | (finalizeRoot ? ROOT : 0),
      );
      return;
    }
    while (len - pos > BLOCK_LEN) {
      this.fillBlockWords(pos, BLOCK_LEN);
      this.compressInto(
        this.workCv,
        this.workBlock,
        this.chunkCounter,
        BLOCK_LEN,
        blocks === 0 ? CHUNK_START : 0,
      );
      this.workCv.set(this.workState.subarray(0, 8));
      blocks += 1;
      pos += BLOCK_LEN;
    }
    const rem = len - pos;
    this.fillBlockWords(pos, rem);
    const flags = (blocks === 0 ? CHUNK_START : 0) | CHUNK_END | (finalizeRoot ? ROOT : 0);
    this.compressInto(this.workCv, this.workBlock, this.chunkCounter, rem, flags);
  }

  private fillBlockWords(start: number, len: number): void {
    this.workBlock.fill(0);
    for (let i = 0; i < len; i++) {
      this.workBlock[i >>> 2] |= this.chunkBuf[start + i] << ((i & 3) * 8);
    }
  }

  update(data: Uint8Array): void {
    let offset = 0;
    while (offset < data.length) {
      if (this.chunkLen === CHUNK_LEN) {
        this.hashChunkInto(CHUNK_LEN, false);
        let newCv = new Uint32Array(8);
        newCv.set(this.workState.subarray(0, 8));
        this.chunkCounter += 1n;
        let total = this.chunkCounter;
        while ((total & 1n) === 0n) {
          const left = this.cvStack.pop();
          if (!left) {
            break;
          }
          this.workBlock.set(left, 0);
          this.workBlock.set(newCv, 8);
          this.compressInto(IV, this.workBlock, 0n, BLOCK_LEN, PARENT);
          newCv.set(this.workState.subarray(0, 8));
          total >>= 1n;
        }
        this.cvStack.push(newCv);
        this.chunkLen = 0;
      }
      const take = Math.min(CHUNK_LEN - this.chunkLen, data.length - offset);
      this.chunkBuf.set(data.subarray(offset, offset + take), this.chunkLen);
      this.chunkLen += take;
      offset += take;
    }
  }

  finalize(): Uint8Array {
    if (this.cvStack.length === 0) {
      this.hashChunkInto(this.chunkLen, true);
      return wordsToBytes(this.workState, 32);
    }
    this.hashChunkInto(this.chunkLen, false);
    const right = new Uint32Array(8);
    right.set(this.workState.subarray(0, 8));
    while (this.cvStack.length > 0) {
      const left = this.cvStack.pop()!;
      const isRoot = this.cvStack.length === 0;
      this.workBlock.set(left, 0);
      this.workBlock.set(right, 8);
      this.compressInto(IV, this.workBlock, 0n, BLOCK_LEN, PARENT | (isRoot ? ROOT : 0));
      right.set(this.workState.subarray(0, 8));
    }
    return wordsToBytes(this.workState, 32);
  }
}

export function deriveLayerId(
  stack: Uint8Array,
  parent: Uint8Array | null,
  root: Uint8Array,
): Uint8Array {
  return wasmDeriveLayerId(stack, parent, root);
}

export function deriveCommitId(input: CommitIdentityInput): Uint8Array {
  return wasmDeriveCommitId(input);
}

export function deriveTraceKey(
  traceSalt: Uint8Array,
  stack: Uint8Array,
  path: Uint8Array,
): Uint8Array {
  return wasmDeriveTraceKey(traceSalt, stack, path);
}
