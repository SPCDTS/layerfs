import { SELF } from "cloudflare:test";

export const TEST_TOKEN = "test-layerfs-bearer-token-2026";

export function makeHex(fillByte: number, lenBytes: number): string {
  return Array.from({ length: lenBytes }, () =>
    fillByte.toString(16).padStart(2, "0"),
  ).join("");
}

export function makeTaggedHex(tag: number, seed: number, lenBytes: number): string {
  const bytes = new Uint8Array(lenBytes);
  bytes[0] = tag;
  for (let i = 1; i < lenBytes; i++) {
    bytes[i] = (seed * 31 + i * 17) & 0xff;
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function makeIdHex(seed: number, lenBytes = 32): string {
  const bytes = new Uint8Array(lenBytes);
  for (let i = 0; i < lenBytes; i++) {
    bytes[i] = ((seed + 1) * 37 + i * 13) & 0xff;
  }
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function bytesToB64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

/**
 * Builds a minimal valid LFPACK directory header matching `validatePackDirectory` in `publish.ts`.
 * domain = 0 -> version 24 (metadata pack, sized, 16 max groups);
 * domain = 1 -> version 25 (chunk pack, sized, 16 max groups).
 */
export function makePackDirectoryB64(domain: 0 | 1, length = 128, groupCount = 1): string {
  const version = domain === 0 ? 24 : 25;
  const slots = groupCount;
  const dirLen = 24 + 16 * slots;
  const buf = new Uint8Array(dirLen);
  const magic = [0x4c, 0x46, 0x50, 0x41, 0x43, 0x4b, 0x00, 0x00];
  buf.set(magic, 0);
  const view = new DataView(buf.buffer);
  view.setUint32(8, version, true);
  view.setUint32(12, groupCount, true);
  view.setUint32(16, length, true);
  view.setUint32(20, 0, true);
  return bytesToB64(buf);
}

export async function apiRequest(
  storeKey: string,
  v1Path: string,
  opts: {
    method?: string;
    body?: unknown;
    token?: string | null;
    useHeaderRouting?: boolean;
  } = {},
): Promise<{ status: number; json: Record<string, unknown>; text: string; response: Response }> {
  const method = opts.method ?? (opts.body !== undefined ? "POST" : "GET");
  const headers = new Headers();
  if (opts.token !== null) {
    headers.set("Authorization", `Bearer ${opts.token ?? TEST_TOKEN}`);
  }
  if (opts.body !== undefined) {
    headers.set("Content-Type", "application/json");
  }
  let url = `https://worker.test/stores/${encodeURIComponent(storeKey)}${v1Path}`;
  if (opts.useHeaderRouting) {
    url = `https://worker.test${v1Path}`;
    headers.set("X-Layerfs-Store", storeKey);
  }
  const response = await SELF.fetch(url, {
    method,
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
  });
  const text = await response.text();
  let json: Record<string, unknown> = {};
  try {
    json = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    json = { raw: text };
  }
  return { status: response.status, json, text, response };
}

export async function initStore(
  storeKey: string,
  bindingKeyHex: string,
  r2Prefix = `stores/${storeKey}/`,
): Promise<Record<string, unknown>> {
  const res = await apiRequest(storeKey, "/v1/init", {
    body: {
      binding_key: bindingKeyHex,
      r2_prefix: r2Prefix,
      store_policy: {
        format_profile: 1,
        small_file_threshold_bytes: 131072,
        whole_file_delta_max_depth: 16,
        chunk_delta_max_depth: 16,
        metadata_delta_max_depth: 8,
        trace_salt: makeHex(0x42, 32),
      },
    },
  });
  if (res.status !== 200) {
    throw new Error(`initStore failed (${res.status}): ${JSON.stringify(res.json)}`);
  }
  return res.json;
}
