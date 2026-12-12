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
const KEYED_HASH = 16;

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

function permute(m: Uint32Array): void {
  const copy = new Uint32Array(m);
  for (let i = 0; i < 16; i++) {
    m[i] = copy[MSG_PERMUTATION[i]];
  }
}

function compress(
  cv: Uint32Array,
  blockWords: Uint32Array,
  counter: bigint,
  blockLen: number,
  flags: number,
): Uint32Array {
  const state = new Uint32Array(16);
  state.set(cv.subarray(0, 8), 0);
  state.set(IV.subarray(0, 4), 8);
  state[12] = Number(counter & 0xffffffffn);
  state[13] = Number((counter >> 32n) & 0xffffffffn);
  state[14] = blockLen >>> 0;
  state[15] = flags >>> 0;

  const m = new Uint32Array(blockWords);
  for (let r = 0; r < 7; r++) {
    round(state, m);
    if (r < 6) {
      permute(m);
    }
  }
  for (let i = 0; i < 8; i++) {
    state[i] = (state[i] ^ state[i + 8]) >>> 0;
    state[i + 8] = (state[i + 8] ^ cv[i]) >>> 0;
  }
  return state;
}

function wordsFromBytes(bytes: Uint8Array, offset: number, len: number): Uint32Array {
  const words = new Uint32Array(16);
  const end = Math.min(len, BLOCK_LEN);
  for (let i = 0; i < end; i++) {
    words[i >>> 2] |= bytes[offset + i] << ((i & 3) * 8);
  }
  return words;
}

function wordsToBytes(words: Uint32Array, byteLen: number): Uint8Array {
  const out = new Uint8Array(byteLen);
  for (let i = 0; i < byteLen; i++) {
    out[i] = (words[i >>> 2] >>> ((i & 3) * 8)) & 0xff;
  }
  return out;
}

interface OutputNode {
  cv: Uint32Array;
  blockWords: Uint32Array;
  counter: bigint;
  blockLen: number;
  flags: number;
}

function parentOutput(
  leftCv: Uint32Array,
  rightCv: Uint32Array,
  keyWords: Uint32Array,
  flags: number,
): OutputNode {
  const blockWords = new Uint32Array(16);
  blockWords.set(leftCv.subarray(0, 8), 0);
  blockWords.set(rightCv.subarray(0, 8), 8);
  return {
    cv: keyWords,
    blockWords,
    counter: 0n,
    blockLen: BLOCK_LEN,
    flags: flags | PARENT,
  };
}

function chainingValue(node: OutputNode): Uint32Array {
  return compress(node.cv, node.blockWords, node.counter, node.blockLen, node.flags).subarray(0, 8);
}

function hashChunk(
  input: Uint8Array,
  start: number,
  len: number,
  chunkCounter: bigint,
  keyWords: Uint32Array,
  flags: number,
): OutputNode {
  let cv: Uint32Array = new Uint32Array(keyWords);
  let pos = 0;
  let blocksCompressed = 0;
  if (len === 0) {
    return {
      cv,
      blockWords: new Uint32Array(16),
      counter: chunkCounter,
      blockLen: 0,
      flags: flags | CHUNK_START | CHUNK_END,
    };
  }
  while (len - pos > BLOCK_LEN) {
    const blockWords = wordsFromBytes(input, start + pos, BLOCK_LEN);
    const blockFlags = flags | (blocksCompressed === 0 ? CHUNK_START : 0);
    cv = compress(cv, blockWords, chunkCounter, BLOCK_LEN, blockFlags).subarray(0, 8);
    blocksCompressed += 1;
    pos += BLOCK_LEN;
  }
  const rem = len - pos;
  const blockWords = wordsFromBytes(input, start + pos, rem);
  const blockFlags = flags | (blocksCompressed === 0 ? CHUNK_START : 0) | CHUNK_END;
  return {
    cv,
    blockWords,
    counter: chunkCounter,
    blockLen: rem,
    flags: blockFlags,
  };
}

function blake3Core(input: Uint8Array, keyWords: Uint32Array, flags: number): Uint8Array {
  const cvStack: Uint32Array[] = [];
  let chunkCounter = 0n;
  let offset = 0;

  if (input.length <= CHUNK_LEN) {
    const node = hashChunk(input, 0, input.length, 0n, keyWords, flags);
    const out = compress(node.cv, node.blockWords, node.counter, node.blockLen, node.flags | ROOT);
    return wordsToBytes(out, 32);
  }

  while (input.length - offset > CHUNK_LEN) {
    const node = hashChunk(input, offset, CHUNK_LEN, chunkCounter, keyWords, flags);
    let newCv = chainingValue(node);
    chunkCounter += 1n;
    let totalChunks = chunkCounter;
    while ((totalChunks & 1n) === 0n) {
      const left = cvStack.pop();
      if (!left) {
        break;
      }
      newCv = chainingValue(parentOutput(left, newCv, keyWords, flags));
      totalChunks >>= 1n;
    }
    cvStack.push(newCv);
    offset += CHUNK_LEN;
  }

  let output = hashChunk(input, offset, input.length - offset, chunkCounter, keyWords, flags);
  while (cvStack.length > 0) {
    const left = cvStack.pop()!;
    output = parentOutput(left, chainingValue(output), keyWords, flags);
  }
  const rootWords = compress(
    output.cv,
    output.blockWords,
    output.counter,
    output.blockLen,
    output.flags | ROOT,
  );
  return wordsToBytes(rootWords, 32);
}

export function blake3(input: Uint8Array): Uint8Array {
  return blake3Core(input, IV, 0);
}

export function blake3Keyed(key: Uint8Array, input: Uint8Array): Uint8Array {
  if (key.length !== 32) {
    throw new Error("blake3Keyed requires a 32-byte key");
  }
  const keyWords = new Uint32Array(8);
  for (let i = 0; i < 32; i++) {
    keyWords[i >>> 2] |= key[i] << ((i & 3) * 8);
  }
  return blake3Core(input, keyWords, KEYED_HASH);
}

const TEXT_ENCODER = new TextEncoder();
const ZERO_BYTE = new Uint8Array([0]);
const TAG_CATALOG_V1 = TEXT_ENCODER.encode("layerfs/history/catalog/v1\0");
const TAG_LAYER_V2 = TEXT_ENCODER.encode("layerfs/layer/v2\0");
const TAG_COMMIT_V3 = TEXT_ENCODER.encode("layerfs/commit/v3\0");
const TAG_SECOND_PARENT = TEXT_ENCODER.encode("\0second-parent\0");
const TAG_META = TEXT_ENCODER.encode("\0meta\0");
const TAG_ATTEMPT = TEXT_ENCODER.encode("\0attempt\0");
// The tag stays `author` byte for byte: it is hashed into every
// Commit id that has one, and a rename would change those ids.
const TAG_AUTHOR = TEXT_ENCODER.encode("\0author\0");

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  let total = 0;
  for (const p of parts) {
    total += p.length;
  }
  const out = new Uint8Array(total);
  let pos = 0;
  for (const p of parts) {
    out.set(p, pos);
    pos += p.length;
  }
  return out;
}

function u64BeBytes(val: number): Uint8Array {
  const buf = new Uint8Array(8);
  const view = new DataView(buf.buffer);
  view.setBigUint64(0, BigInt(val), false);
  return buf;
}

function optBytes(value: Uint8Array | null | undefined): Uint8Array {
  if (!value) {
    return ZERO_BYTE;
  }
  const out = new Uint8Array(1 + value.length);
  out[0] = 1;
  out.set(value, 1);
  return out;
}

export function deriveCatalogId(bindingKey: Uint8Array): Uint8Array {
  return blake3(concatBytes([TAG_CATALOG_V1, bindingKey]));
}

export function deriveLayerId(
  stack: Uint8Array,
  parent: Uint8Array | null,
  root: Uint8Array,
): Uint8Array {
  const digest = blake3(
    concatBytes([
      TAG_LAYER_V2,
      stack,
      optBytes(parent),
      root,
    ]),
  );
  const out = new Uint8Array(33);
  out[0] = 0x32;
  out.set(digest, 1);
  return out;
}

export interface CommitIdentityInput {
  root: Uint8Array;
  parent: Uint8Array | null;
  baseLayer: Uint8Array;
  secondParent: Uint8Array | null;
  branch: Uint8Array | null;
  viaCode: number;
  message: string | null;
  mergedFrom: Uint8Array | null;
  displaced: Uint8Array | null;
  attempt: Uint8Array | null;
  caller: string | null;
}

export function deriveCommitId(input: CommitIdentityInput): Uint8Array {
  const parts: Uint8Array[] = [
    TAG_COMMIT_V3,
    input.root,
    optBytes(input.parent),
    input.baseLayer,
  ];
  if (input.secondParent) {
    parts.push(TAG_SECOND_PARENT, input.secondParent);
  }
  parts.push(
    TAG_META,
    optBytes(input.branch),
    new Uint8Array([input.viaCode]),
  );
  const msgBytes = input.message !== null ? TEXT_ENCODER.encode(input.message) : null;
  parts.push(u64BeBytes(msgBytes ? msgBytes.length : 0), optBytes(msgBytes));
  parts.push(optBytes(input.mergedFrom), optBytes(input.displaced));
  if (input.attempt) {
    parts.push(TAG_ATTEMPT, input.attempt);
  }
  if (input.caller !== null) {
    const callerBytes = TEXT_ENCODER.encode(input.caller);
    parts.push(
      TAG_AUTHOR,
      u64BeBytes(callerBytes.length),
      callerBytes,
    );
  }
  const digest = blake3(concatBytes(parts));
  const out = new Uint8Array(33);
  out[0] = 0x12;
  out.set(digest, 1);
  return out;
}

export function deriveTraceKey(
  traceSalt: Uint8Array,
  stack: Uint8Array,
  path: Uint8Array,
): Uint8Array {
  return blake3Keyed(traceSalt, concatBytes([stack, path]));
}
