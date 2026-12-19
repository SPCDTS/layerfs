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

export function blake3(input: Uint8Array): Uint8Array {
  return wasmBlake3(input);
}

export function blake3Keyed(key: Uint8Array, input: Uint8Array): Uint8Array {
  return wasmBlake3Keyed(key, input);
}

export function deriveCatalogId(bindingKey: Uint8Array): Uint8Array {
  return wasmDeriveCatalogId(bindingKey);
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
