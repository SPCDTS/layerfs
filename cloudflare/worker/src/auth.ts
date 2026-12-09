import { WorkerEnv } from "./types";

const TEXT_ENCODER = new TextEncoder();

const REDACT_KEYS = new Set([
  "authorization",
  "token",
  "worker_token",
  "secret",
  "r2_secret_key",
  "secret_key",
  "password",
]);

function sanitizeLogValue(key: string, value: unknown): unknown {
  if (REDACT_KEYS.has(key.toLowerCase())) {
    return "[REDACTED]";
  }
  if (typeof value === "object" && value !== null && !Array.isArray(value)) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = sanitizeLogValue(k, v);
    }
    return out;
  }
  return value;
}

export function logEvent(
  level: "info" | "warn" | "error",
  event: string,
  fields: Record<string, unknown> = {},
): void {
  const safeFields: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(fields)) {
    safeFields[k] = sanitizeLogValue(k, v);
  }
  const line = JSON.stringify({
    ts: new Date().toISOString(),
    level,
    event,
    ...safeFields,
  });
  if (level === "error") {
    console.error(line);
  } else if (level === "warn") {
    console.warn(line);
  } else {
    console.log(line);
  }
}

export async function verifyBearerAuth(request: Request, env: WorkerEnv): Promise<boolean> {
  const expected = env.LAYERFS_AUTH_TOKEN;
  if (!expected || expected.length === 0) {
    return false;
  }
  const header = request.headers.get("Authorization");
  if (!header) {
    return false;
  }
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  if (!match) {
    return false;
  }
  const provided = match[1];
  const [providedHash, expectedHash] = await Promise.all([
    crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(provided)),
    crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(expected)),
  ]);
  return crypto.subtle.timingSafeEqual(providedHash, expectedHash);
}
