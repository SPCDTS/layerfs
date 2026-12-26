export interface WorkerEnv {
  STORE_DO: DurableObjectNamespace;
  PACKS_BUCKET: R2Bucket;
  LAYERFS_AUTH_TOKEN?: string;
  LAYERFS_GC_GRACE_MS?: string;
  LAYERFS_AUTO_SNAPSHOT_INTERVAL?: string;
  LAYERFS_DEFAULT_LOCATION_HINT?: string;
}

export const VALID_LOCATION_HINTS: ReadonlySet<string> = new Set<DurableObjectLocationHint>([
  "wnam",
  "enam",
  "sam",
  "weur",
  "eeur",
  "apac",
  "oc",
  "afr",
  "me",
]);

export class StoreHttpError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: Record<string, unknown>;

  constructor(
    status: number,
    code: string,
    message: string,
    details?: Record<string, unknown>,
  ) {
    super(message);
    this.name = "StoreHttpError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

const HEX_TABLE: readonly string[] = Array.from({ length: 256 }, (_, i) =>
  i.toString(16).padStart(2, "0"),
);

const HEX_NIBBLE = new Int8Array(128).fill(-1);
for (let i = 0; i < 10; i++) {
  HEX_NIBBLE[48 + i] = i;
}
for (let i = 0; i < 6; i++) {
  HEX_NIBBLE[65 + i] = 10 + i;
  HEX_NIBBLE[97 + i] = 10 + i;
}

const B64_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_ENC = new Uint8Array(64);
for (let i = 0; i < 64; i++) {
  B64_ENC[i] = B64_ALPHA.charCodeAt(i);
}
const B64_TEXT_DECODER = new TextDecoder();

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) {
      return false;
    }
  }
  return true;
}

export function bytesToHex(bytes: Uint8Array): string {
  const len = bytes.length;
  let out = "";
  let i = 0;
  for (; i + 4 <= len; i += 4) {
    out +=
      HEX_TABLE[bytes[i]] +
      HEX_TABLE[bytes[i + 1]] +
      HEX_TABLE[bytes[i + 2]] +
      HEX_TABLE[bytes[i + 3]];
  }
  for (; i < len; i++) {
    out += HEX_TABLE[bytes[i]];
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  if (typeof hex !== "string" || (hex.length & 1) !== 0) {
    throw new StoreHttpError(400, "invalid_input", "invalid hex string");
  }
  const n = hex.length >>> 1;
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) {
    const j = i << 1;
    const c0 = hex.charCodeAt(j);
    const c1 = hex.charCodeAt(j + 1);
    const hi = c0 < 128 ? HEX_NIBBLE[c0] : -1;
    const lo = c1 < 128 ? HEX_NIBBLE[c1] : -1;
    if ((hi | lo) < 0) {
      throw new StoreHttpError(400, "invalid_input", "invalid hex string");
    }
    out[i] = (hi << 4) | lo;
  }
  return out;
}

export function requireHexBytes(
  value: unknown,
  expectedLen: number,
  field: string,
): Uint8Array {
  if (typeof value !== "string") {
    throw new StoreHttpError(400, "invalid_input", `${field} must be a hex string`);
  }
  const bytes = hexToBytes(value);
  if (bytes.length !== expectedLen) {
    throw new StoreHttpError(
      400,
      "invalid_input",
      `${field} must be ${expectedLen} bytes (got ${bytes.length})`,
    );
  }
  return bytes;
}

export function optionalHexBytes(
  value: unknown,
  expectedLen: number,
  field: string,
): Uint8Array | null {
  if (value === undefined || value === null) {
    return null;
  }
  return requireHexBytes(value, expectedLen, field);
}

export function bytesToB64(bytes: Uint8Array): string {
  const len = bytes.length;
  if (len === 0) {
    return "";
  }
  const outLen = (((len + 2) / 3) | 0) * 4;
  const out = new Uint8Array(outLen);
  let i = 0;
  let o = 0;
  const limit = len - (len % 3);
  while (i < limit) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out[o] = B64_ENC[(n >>> 18) & 63];
    out[o + 1] = B64_ENC[(n >>> 12) & 63];
    out[o + 2] = B64_ENC[(n >>> 6) & 63];
    out[o + 3] = B64_ENC[n & 63];
    i += 3;
    o += 4;
  }
  const rem = len - i;
  if (rem === 1) {
    const n = bytes[i];
    out[o] = B64_ENC[n >>> 2];
    out[o + 1] = B64_ENC[(n & 3) << 4];
    out[o + 2] = 61;
    out[o + 3] = 61;
  } else if (rem === 2) {
    const n = (bytes[i] << 8) | bytes[i + 1];
    out[o] = B64_ENC[n >>> 10];
    out[o + 1] = B64_ENC[(n >>> 4) & 63];
    out[o + 2] = B64_ENC[(n & 15) << 2];
    out[o + 3] = 61;
  }
  return B64_TEXT_DECODER.decode(out);
}

export function b64ToBytes(b64: string): Uint8Array {
  if (typeof b64 !== "string") {
    throw new StoreHttpError(400, "invalid_input", "expected base64 string");
  }
  let bin: string;
  try {
    bin = atob(b64);
  } catch {
    throw new StoreHttpError(400, "invalid_input", "invalid base64 string");
  }
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function requireB64Bytes(value: unknown, field: string): Uint8Array {
  if (typeof value !== "string") {
    throw new StoreHttpError(400, "invalid_input", `${field} must be a base64 string`);
  }
  return b64ToBytes(value);
}

export function asRecord(value: unknown, label: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new StoreHttpError(400, "invalid_input", `${label} must be a JSON object`);
  }
  return value as Record<string, unknown>;
}

export function requireString(value: unknown, field: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new StoreHttpError(400, "invalid_input", `${field} must be a non-empty string`);
  }
  return value;
}

export function requireInt(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isInteger(value)) {
    throw new StoreHttpError(400, "invalid_input", `${field} must be an integer`);
  }
  return value;
}

export function optionalInt(value: unknown, field: string): number | null {
  if (value === undefined || value === null) {
    return null;
  }
  return requireInt(value, field);
}

export function toBytes(value: unknown): Uint8Array {
  if (value instanceof Uint8Array) {
    return value;
  }
  if (value instanceof ArrayBuffer) {
    return new Uint8Array(value);
  }
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  throw new StoreHttpError(500, "integrity", "expected SQLite BLOB");
}

export function toOptBytes(value: unknown): Uint8Array | null {
  if (value === null || value === undefined) {
    return null;
  }
  return toBytes(value);
}

export function toSqlBlob(bytes: Uint8Array): ArrayBuffer {
  if (
    bytes.buffer instanceof ArrayBuffer &&
    bytes.byteOffset === 0 &&
    bytes.byteLength === bytes.buffer.byteLength
  ) {
    return bytes.buffer;
  }
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function toOptSqlBlob(bytes: Uint8Array | null): ArrayBuffer | null {
  return bytes ? toSqlBlob(bytes) : null;
}

export interface ChangeEntry {
  seq: number;
  kind: string;
  payload: Record<string, unknown>;
  created_ms: number;
}

export interface PackDescriptorInput {
  pack_id: number;
  domain: number;
  digest: string;
  length: number;
  directory_b64: string;
}

export interface ObjectLocationInput {
  object_id: string;
  role: number;
  canonical_length: number;
  pack_id: number;
  group_number: number;
  record_number: number;
  base?: string | null;
}

export interface InodeValueBlockInput {
  first_ordinal: number;
  last_ordinal: number;
  body_b64: string;
}

export interface ContentSignatureInput {
  slot: number;
  stamp: number;
  object_id: string;
  signature: string;
}

export interface PublicationInput {
  packs: PackDescriptorInput[];
  objects: ObjectLocationInput[];
  inode_values: InodeValueBlockInput[];
  signatures: ContentSignatureInput[];
  release_ordinals?: { first: number; count: number } | null;
}

export interface BindingHintBlockInput {
  grp: number;
  body_b64: string;
}

export interface CommitMetaInput {
  via: number;
  message?: string | null;
  caller?: string | null;
  merged_from?: string | null;
  lww_b64?: string | null;
  logical?: number;
  new_canonical?: number;
  new_stored?: number;
  new_metadata?: number;
  displaced?: string | null;
  attempt?: string | null;
  time_ms?: number | null;
}
