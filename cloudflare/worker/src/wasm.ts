import wasmModule from "./layerfs_cloudflare_wasm.wasm";

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

interface WasmExports {
  readonly memory: WebAssembly.Memory;
  wasm_in_prepare(len: number): number;
  wasm_out_ptr(): number;
  wasm_out_len(): number;
  cf_blake3(): number;
  cf_blake3_keyed(): number;
  cf_derive_catalog_id(): number;
  cf_derive_layer_id(): number;
  cf_derive_commit_id(): number;
  cf_derive_trace_key(): number;
  cf_check_history_name(): number;
  cf_validate_commit_text(): number;
  cf_encode_ancestor_step(): number;
  cf_decode_ancestors(): number;
  cf_decode_place_tokens(): number;
  cf_evaluate_shared_liveness(): number;
  cf_role_has_references(roleCode: number): number;
  cf_crc32c(): number;
  cf_validate_pack_directory(): number;
  cf_parse_pack_directory(): number;
  cf_extract_framed_record(): number;
  cf_extract_sparse_delta_base(): number;
  cf_apply_pooled_delta(): number;
  cf_inspect_object_references(): number;
  cf_decode_inode_block_refs(): number;
}

function isWasmExports(raw: WebAssembly.Exports): raw is WebAssembly.Exports & WasmExports {
  return (
    raw.memory instanceof WebAssembly.Memory &&
    typeof raw.wasm_in_prepare === "function" &&
    typeof raw.wasm_out_ptr === "function" &&
    typeof raw.wasm_out_len === "function" &&
    typeof raw.cf_blake3 === "function" &&
    typeof raw.cf_derive_commit_id === "function" &&
    typeof raw.cf_inspect_object_references === "function"
  );
}

let cachedExports: WasmExports | null = null;

function getWasm(): WasmExports {
  if (cachedExports !== null) {
    return cachedExports;
  }
  const instance = new WebAssembly.Instance(wasmModule, {});
  if (!isWasmExports(instance.exports)) {
    throw new Error("layerfs_cloudflare_wasm exports mismatch");
  }
  cachedExports = instance.exports;
  return cachedExports;
}

function withWasm<T>(fn: (wasm: WasmExports) => T): T {
  const wasm = getWasm();
  try {
    return fn(wasm);
  } catch (err) {
    if (err instanceof WebAssembly.RuntimeError) {
      cachedExports = null;
    }
    throw err;
  }
}

function isU8Code(code: number): boolean {
  return Number.isInteger(code) && code >= 0 && code <= 255;
}

function writeInput(wasm: WasmExports, bytes: Uint8Array): void {
  const ptr = wasm.wasm_in_prepare(bytes.byteLength);
  if (bytes.byteLength > 0) {
    new Uint8Array(wasm.memory.buffer, ptr, bytes.byteLength).set(bytes);
  }
}

function writeInputParts(wasm: WasmExports, parts: readonly Uint8Array[]): void {
  let total = 0;
  for (const p of parts) {
    total += p.byteLength;
  }
  const ptr = wasm.wasm_in_prepare(total);
  if (total > 0) {
    const dest = new Uint8Array(wasm.memory.buffer, ptr, total);
    let pos = 0;
    for (const p of parts) {
      dest.set(p, pos);
      pos += p.byteLength;
    }
  }
}

function readOutputCopy(wasm: WasmExports): Uint8Array {
  const ptr = wasm.wasm_out_ptr();
  const len = wasm.wasm_out_len();
  return new Uint8Array(wasm.memory.buffer, ptr, len).slice();
}

function u32LeBytes(val: number): Uint8Array {
  const buf = new Uint8Array(4);
  new DataView(buf.buffer).setUint32(0, val >>> 0, true);
  return buf;
}

function i64LeBytes(val: number): Uint8Array {
  const buf = new Uint8Array(8);
  new DataView(buf.buffer).setBigInt64(0, BigInt(val), true);
  return buf;
}

function optFixedPart(bytes: Uint8Array | null | undefined, expectedLen: number): Uint8Array {
  if (!bytes) {
    return new Uint8Array([0]);
  }
  if (bytes.byteLength !== expectedLen) {
    throw new Error(`expected ${expectedLen}-byte identity, got ${bytes.byteLength}`);
  }
  const out = new Uint8Array(1 + expectedLen);
  out[0] = 1;
  out.set(bytes, 1);
  return out;
}

function optStrPart(text: string | null | undefined): Uint8Array {
  if (text === null || text === undefined) {
    return new Uint8Array([0]);
  }
  const utf8 = TEXT_ENCODER.encode(text);
  const out = new Uint8Array(1 + 4 + utf8.byteLength);
  out[0] = 1;
  new DataView(out.buffer).setUint32(1, utf8.byteLength, true);
  out.set(utf8, 5);
  return out;
}

export function wasmBlake3(input: Uint8Array): Uint8Array {
  return withWasm((wasm) => {
    writeInput(wasm, input);
    if (wasm.cf_blake3() !== 0) {
      throw new Error("cf_blake3 failed");
    }
    return readOutputCopy(wasm);
  });
}

export function wasmBlake3Keyed(key: Uint8Array, input: Uint8Array): Uint8Array {
  if (key.byteLength !== 32) {
    throw new Error("blake3Keyed requires a 32-byte key");
  }
  return withWasm((wasm) => {
    writeInputParts(wasm, [key, input]);
    if (wasm.cf_blake3_keyed() !== 0) {
      throw new Error("cf_blake3_keyed failed");
    }
    return readOutputCopy(wasm);
  });
}

export function wasmDeriveCatalogId(bindingKey: Uint8Array): Uint8Array {
  return withWasm((wasm) => {
    writeInput(wasm, bindingKey);
    if (wasm.cf_derive_catalog_id() !== 0) {
      throw new Error("invalid binding_key for CatalogId derivation");
    }
    return readOutputCopy(wasm);
  });
}

export function wasmDeriveLayerId(
  stack: Uint8Array,
  parent: Uint8Array | null,
  root: Uint8Array,
): Uint8Array {
  return withWasm((wasm) => {
    writeInputParts(wasm, [stack, optFixedPart(parent, 33), root]);
    if (wasm.cf_derive_layer_id() !== 0) {
      throw new Error("invalid inputs for LayerId derivation");
    }
    return readOutputCopy(wasm);
  });
}

export interface WasmCommitIdentityInput {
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

export function wasmDeriveCommitId(input: WasmCommitIdentityInput): Uint8Array {
  if (!isU8Code(input.viaCode)) {
    throw new Error("invalid viaCode for CommitId derivation");
  }
  return withWasm((wasm) => {
    writeInputParts(wasm, [
      input.root,
      optFixedPart(input.parent, 33),
      input.baseLayer,
      optFixedPart(input.secondParent, 33),
      optFixedPart(input.branch, 17),
      new Uint8Array([input.viaCode]),
      optStrPart(input.message),
      optFixedPart(input.mergedFrom, 33),
      optFixedPart(input.displaced, 33),
      optFixedPart(input.attempt, 16),
      optStrPart(input.caller),
    ]);
    if (wasm.cf_derive_commit_id() !== 0) {
      throw new Error("invalid inputs for CommitId derivation");
    }
    return readOutputCopy(wasm);
  });
}

export function wasmDeriveTraceKey(
  traceSalt: Uint8Array,
  stack: Uint8Array,
  path: Uint8Array,
): Uint8Array {
  return withWasm((wasm) => {
    writeInputParts(wasm, [traceSalt, stack, path]);
    if (wasm.cf_derive_trace_key() !== 0) {
      throw new Error("invalid inputs for trace key derivation");
    }
    return readOutputCopy(wasm);
  });
}

export function wasmCheckHistoryName(name: string): boolean {
  return withWasm((wasm) => {
    writeInput(wasm, TEXT_ENCODER.encode(name));
    return wasm.cf_check_history_name() === 0;
  });
}

export function wasmValidateCommitText(
  viaCode: number,
  message: string | null,
  caller: string | null,
): string | null {
  if (!isU8Code(viaCode)) {
    return null;
  }
  return withWasm((wasm) => {
    writeInputParts(wasm, [
      new Uint8Array([viaCode]),
      optStrPart(message),
      optStrPart(caller),
    ]);
    if (wasm.cf_validate_commit_text() !== 0) {
      return null;
    }
    return TEXT_DECODER.decode(readOutputCopy(wasm));
  });
}

export function wasmEncodeAncestorStep(
  selfPackId: number,
  basePackId: number,
  groupNumber: number,
  recordNumber: number,
  canonicalLength: number,
  baseAncestors: Uint8Array,
): Uint8Array | null {
  return withWasm((wasm) => {
    writeInputParts(wasm, [
      i64LeBytes(selfPackId),
      i64LeBytes(basePackId),
      u32LeBytes(groupNumber),
      u32LeBytes(recordNumber),
      u32LeBytes(canonicalLength),
      baseAncestors,
    ]);
    if (wasm.cf_encode_ancestor_step() !== 0) {
      return null;
    }
    return readOutputCopy(wasm);
  });
}

export interface WasmAncestorEntry {
  packId: number;
  groupNumber: number;
  recordNumber: number;
  canonicalLength: number;
}

export function wasmDecodeAncestors(
  ownPackId: number,
  list: Uint8Array,
): WasmAncestorEntry[] | null {
  return withWasm((wasm) => {
    writeInputParts(wasm, [i64LeBytes(ownPackId), list]);
    if (wasm.cf_decode_ancestors() !== 0) {
      return null;
    }
    const ptr = wasm.wasm_out_ptr();
    const len = wasm.wasm_out_len();
    const view = new DataView(wasm.memory.buffer, ptr, len);
    const count = len / 20;
    const out: WasmAncestorEntry[] = [];
    for (let i = 0; i < count; i++) {
      const base = i * 20;
      out.push({
        packId: Number(view.getBigInt64(base, true)),
        groupNumber: view.getUint32(base + 8, true),
        recordNumber: view.getUint32(base + 12, true),
        canonicalLength: view.getUint32(base + 16, true),
      });
    }
    return out;
  });
}

export function wasmDecodePlaceTokens(evidence: string): {
  machine_incarnation: string | null;
  sandbox_generation: string | null;
} {
  return withWasm((wasm) => {
    writeInput(wasm, TEXT_ENCODER.encode(evidence));
    if (wasm.cf_decode_place_tokens() !== 0) {
      return { machine_incarnation: null, sandbox_generation: null };
    }
    const raw = readOutputCopy(wasm);
    const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    let at = 0;
    const readOpt = (): string | null => {
      const tag = raw[at++];
      if (tag === 0) {
        return null;
      }
      const len = view.getUint32(at, true);
      at += 4;
      const str = TEXT_DECODER.decode(raw.subarray(at, at + len));
      at += len;
      return str;
    };
    return {
      machine_incarnation: readOpt(),
      sandbox_generation: readOpt(),
    };
  });
}

export function wasmEvaluateSharedLiveness(
  intentInc: string | null,
  intentGen: string | null,
  currentInc: string | null,
  currentGen: string | null,
  retiredGen: string | null,
): "live" | "uncertain" {
  return withWasm((wasm) => {
    writeInputParts(wasm, [
      optStrPart(intentInc),
      optStrPart(intentGen),
      optStrPart(currentInc),
      optStrPart(currentGen),
      optStrPart(retiredGen),
    ]);
    if (wasm.cf_evaluate_shared_liveness() !== 0) {
      return "uncertain";
    }
    const out = readOutputCopy(wasm);
    return out[0] === 0 ? "live" : "uncertain";
  });
}

export function wasmRoleHasReferences(roleCode: number): boolean {
  if (!isU8Code(roleCode)) {
    return false;
  }
  return withWasm((wasm) => wasm.cf_role_has_references(roleCode) === 1);
}

export function wasmCrc32c(input: Uint8Array): number {
  return withWasm((wasm) => {
    writeInput(wasm, input);
    if (wasm.cf_crc32c() !== 0) {
      throw new Error("cf_crc32c failed");
    }
    const out = readOutputCopy(wasm);
    return new DataView(out.buffer, out.byteOffset, 4).getUint32(0, true);
  });
}

export function wasmValidatePackDirectory(
  domain: number,
  expectedLen: number,
  directory: Uint8Array,
): string | null {
  if (domain !== 0 && domain !== 1) {
    return "invalid pack domain";
  }
  if (!Number.isInteger(expectedLen) || expectedLen < 0 || expectedLen > 0xffffffff) {
    return "pack length out of bounds";
  }
  return withWasm((wasm) => {
    writeInputParts(wasm, [new Uint8Array([domain]), u32LeBytes(expectedLen), directory]);
    if (wasm.cf_validate_pack_directory() !== 0) {
      return "invalid pack directory";
    }
    if (wasm.wasm_out_len() === 0) {
      return null;
    }
    return TEXT_DECODER.decode(readOutputCopy(wasm));
  });
}

export type WasmPackLane = "ordinary" | "chunk" | "whole_file" | "singleton";

export interface WasmGroupView {
  start: number;
  end: number;
  decodedLength: number;
  zstd: boolean;
}

export interface WasmParsedPackDir {
  lane: WasmPackLane;
  laneCode: number;
  groupCount: number;
  used: number;
  bodyOffset: number;
  groups: WasmGroupView[];
}

const LANE_NAMES: readonly WasmPackLane[] = ["ordinary", "chunk", "whole_file", "singleton"];

export function wasmParsePackDirectory(
  expectedLen: number,
  dir: Uint8Array,
): WasmParsedPackDir | null {
  if (!Number.isInteger(expectedLen) || expectedLen < 0 || expectedLen > 0xffffffff) {
    return null;
  }
  return withWasm((wasm) => {
    writeInputParts(wasm, [u32LeBytes(expectedLen), dir]);
    if (wasm.cf_parse_pack_directory() !== 0) {
      return null;
    }
    const ptr = wasm.wasm_out_ptr();
    const len = wasm.wasm_out_len();
    if (len < 16) {
      return null;
    }
    const view = new DataView(wasm.memory.buffer, ptr, len);
    const laneCode = view.getUint8(0);
    const lane = LANE_NAMES[laneCode];
    if (!lane) {
      return null;
    }
    const used = view.getUint32(4, true);
    const bodyOffset = view.getUint32(8, true);
    const groupCount = view.getUint32(12, true);
    const groups: WasmGroupView[] = [];
    for (let i = 0; i < groupCount; i++) {
      const base = 16 + i * 16;
      groups.push({
        start: view.getUint32(base, true),
        end: view.getUint32(base + 4, true),
        decodedLength: view.getUint32(base + 8, true),
        zstd: view.getUint32(base + 12, true) !== 0,
      });
    }
    return { lane, laneCode, groupCount, used, bodyOffset, groups };
  });
}

export function wasmExtractFramedRecord(
  groupBody: Uint8Array,
  recordNumber: number,
): Uint8Array | null {
  if (!Number.isInteger(recordNumber) || recordNumber < 0 || recordNumber > 0xffffffff) {
    return null;
  }
  return withWasm((wasm) => {
    writeInputParts(wasm, [u32LeBytes(recordNumber), groupBody]);
    if (wasm.cf_extract_framed_record() !== 0) {
      return null;
    }
    return readOutputCopy(wasm);
  });
}

export function wasmExtractSparseDeltaBase(
  laneCode: number,
  recHeader: Uint8Array,
): Uint8Array | null {
  if (!isU8Code(laneCode)) {
    return null;
  }
  return withWasm((wasm) => {
    writeInputParts(wasm, [new Uint8Array([laneCode]), recHeader]);
    if (wasm.cf_extract_sparse_delta_base() !== 0 || wasm.wasm_out_len() !== 32) {
      return null;
    }
    return readOutputCopy(wasm);
  });
}

export function wasmApplyPooledDelta(
  base: Uint8Array,
  instructions: Uint8Array,
  opCount: number,
  outputLength: number,
): Uint8Array | null {
  if (
    !Number.isInteger(opCount) ||
    opCount < 0 ||
    opCount > 0xffffffff ||
    !Number.isInteger(outputLength) ||
    outputLength < 0 ||
    outputLength > 0xffffffff
  ) {
    return null;
  }
  return withWasm((wasm) => {
    writeInputParts(wasm, [
      u32LeBytes(outputLength),
      u32LeBytes(opCount),
      u32LeBytes(base.byteLength),
      base,
      instructions,
    ]);
    if (wasm.cf_apply_pooled_delta() !== 0) {
      return null;
    }
    return readOutputCopy(wasm);
  });
}

export type WasmInspectedRefs =
  | { readonly kind: "direct"; readonly refs: Uint8Array[] }
  | { readonly kind: "pooled"; readonly ordinals: number[] };

export function wasmInspectObjectReferences(
  role: number,
  body: Uint8Array,
): WasmInspectedRefs | null {
  if (!isU8Code(role)) {
    return null;
  }
  return withWasm((wasm) => {
    writeInputParts(wasm, [new Uint8Array([role]), body]);
    if (wasm.cf_inspect_object_references() !== 0) {
      return null;
    }
    const raw = readOutputCopy(wasm);
    if (raw.byteLength < 1) {
      return null;
    }
    if (raw[0] === 0) {
      const refs: Uint8Array[] = [];
      for (let off = 1; off + 32 <= raw.byteLength; off += 32) {
        refs.push(raw.slice(off, off + 32));
      }
      return { kind: "direct", refs };
    }
    if (raw[0] === 1) {
      const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
      const ordinals: number[] = [];
      for (let off = 1; off + 4 <= raw.byteLength; off += 4) {
        ordinals.push(view.getUint32(off, true));
      }
      return { kind: "pooled", ordinals };
    }
    return null;
  });
}

export function wasmDecodeInodeBlockRefs(
  first: number,
  last: number,
  wantedOrdinals: readonly number[],
  body: Uint8Array,
): Uint8Array[] | null {
  return withWasm((wasm) => {
    const wantedBuf = new Uint8Array(wantedOrdinals.length * 4);
    const wv = new DataView(wantedBuf.buffer);
    for (let i = 0; i < wantedOrdinals.length; i++) {
      wv.setUint32(i * 4, wantedOrdinals[i] >>> 0, true);
    }
    writeInputParts(wasm, [
      u32LeBytes(first),
      u32LeBytes(last),
      u32LeBytes(wantedOrdinals.length),
      wantedBuf,
      body,
    ]);
    if (wasm.cf_decode_inode_block_refs() !== 0) {
      return null;
    }
    const raw = readOutputCopy(wasm);
    const refs: Uint8Array[] = [];
    for (let off = 0; off + 32 <= raw.byteLength; off += 32) {
      refs.push(raw.slice(off, off + 32));
    }
    return refs;
  });
}
