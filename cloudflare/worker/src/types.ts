export interface WorkerEnv {
  STORE_DO: DurableObjectNamespace;
  PACKS_BUCKET: R2Bucket;
  LAYERFS_AUTH_TOKEN?: string;
  LAYERFS_GC_GRACE_MS?: string;
}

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

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function hexToBytes(hex: string): Uint8Array {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new StoreHttpError(400, "invalid_input", "invalid hex string");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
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
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    const slice = bytes.subarray(i, i + chunk);
    bin += String.fromCharCode(...slice);
  }
  return btoa(bin);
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
