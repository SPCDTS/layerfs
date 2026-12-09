const TEXT_ENCODER = new TextEncoder();

export interface R2S3Env {
  PACKS_BUCKET: R2Bucket;
  R2_E2E_ACCESS_KEY?: string;
  R2_E2E_SECRET_KEY?: string;
  R2_E2E_BUCKET?: string;
}

function toHex(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function fromHex(hex: string): Uint8Array | null {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

async function sha256Bytes(data: Uint8Array | string): Promise<Uint8Array> {
  const bytes = typeof data === "string" ? TEXT_ENCODER.encode(data) : data;
  const buf = await crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(buf);
}

async function hmacSha256(key: Uint8Array, msg: string): Promise<Uint8Array> {
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    key,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", cryptoKey, TEXT_ENCODER.encode(msg));
  return new Uint8Array(sig);
}

function encodeRfc3986(text: string): string {
  let out = "";
  for (const byte of TEXT_ENCODER.encode(text)) {
    const ch = String.fromCharCode(byte);
    if (
      (byte >= 0x41 && byte <= 0x5a) ||
      (byte >= 0x61 && byte <= 0x7a) ||
      (byte >= 0x30 && byte <= 0x39) ||
      ch === "-" ||
      ch === "_" ||
      ch === "." ||
      ch === "~"
    ) {
      out += ch;
    } else {
      out += `%${byte.toString(16).toUpperCase().padStart(2, "0")}`;
    }
  }
  return out;
}

function canonicalQueryString(url: URL): string {
  const pairs: Array<[string, string]> = [];
  for (const [k, v] of url.searchParams.entries()) {
    pairs.push([encodeRfc3986(k), encodeRfc3986(v)]);
  }
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
  return pairs.map(([k, v]) => `${k}=${v}`).join("&");
}

function s3XmlError(status: number, code: string, message: string): Response {
  const body = `<?xml version="1.0" encoding="UTF-8"?><Error><Code>${escapeXml(code)}</Code><Message>${escapeXml(message)}</Message></Error>`;
  return new Response(body, {
    status,
    headers: { "Content-Type": "application/xml" },
  });
}

function escapeXml(text: string): string {
  return text
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

async function timingSafeEqualStr(a: string, b: string): Promise<boolean> {
  const [ha, hb] = await Promise.all([sha256Bytes(a), sha256Bytes(b)]);
  return crypto.subtle.timingSafeEqual(ha, hb);
}

async function verifySigV4(
  request: Request,
  url: URL,
  bodyBytes: Uint8Array,
  accessKey: string,
  secretKey: string,
): Promise<boolean> {
  const auth = request.headers.get("Authorization");
  if (!auth) {
    return false;
  }
  const m =
    /^AWS4-HMAC-SHA256\s+Credential=([^/]+)\/(\d{8})\/([^/]+)\/s3\/aws4_request,\s*SignedHeaders=([^,]+),\s*Signature=([0-9a-fA-F]{64})$/.exec(
      auth.trim(),
    );
  if (!m) {
    return false;
  }
  const [, reqKey, date, region, signedHeadersRaw, providedSigHex] = m;
  if (!(await timingSafeEqualStr(reqKey, accessKey))) {
    return false;
  }
  const amzDate = request.headers.get("x-amz-date");
  const payloadHash = request.headers.get("x-amz-content-sha256");
  if (!amzDate || !payloadHash || !amzDate.startsWith(date)) {
    return false;
  }
  const computedPayloadHex = toHex(await sha256Bytes(bodyBytes));
  if (!(await timingSafeEqualStr(payloadHash.toLowerCase(), computedPayloadHex))) {
    return false;
  }
  const signedHeaders = signedHeadersRaw
    .split(";")
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  if (
    signedHeaders.length === 0 ||
    !signedHeaders.includes("host") ||
    !signedHeaders.includes("x-amz-date") ||
    !signedHeaders.includes("x-amz-content-sha256")
  ) {
    return false;
  }
  const canonicalHeaders = signedHeaders
    .map((name) => `${name}:${(request.headers.get(name) ?? "").trim()}\n`)
    .join("");
  const canonicalRequest = [
    request.method.toUpperCase(),
    url.pathname,
    canonicalQueryString(url),
    canonicalHeaders,
    signedHeaders.join(";"),
    payloadHash,
  ].join("\n");
  const scope = `${date}/${region}/s3/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    amzDate,
    scope,
    toHex(await sha256Bytes(canonicalRequest)),
  ].join("\n");

  const kDate = await hmacSha256(TEXT_ENCODER.encode(`AWS4${secretKey}`), date);
  const kRegion = await hmacSha256(kDate, region);
  const kService = await hmacSha256(kRegion, "s3");
  const kSigning = await hmacSha256(kService, "aws4_request");
  const expectedSig = await hmacSha256(kSigning, stringToSign);
  const providedSig = fromHex(providedSigHex);
  if (!providedSig || providedSig.length !== expectedSig.length) {
    return false;
  }
  return crypto.subtle.timingSafeEqual(providedSig, expectedSig);
}

export async function handleR2S3Request(request: Request, env: R2S3Env): Promise<Response> {
  const accessKey = env.R2_E2E_ACCESS_KEY;
  const secretKey = env.R2_E2E_SECRET_KEY;
  const expectedBucket = env.R2_E2E_BUCKET || "layerfs-e2e-packs";
  if (!accessKey || !secretKey) {
    return s3XmlError(403, "AccessDenied", "R2 S3 adapter credentials are not configured");
  }

  const url = new URL(request.url);
  const rel = url.pathname.replace(/^\/r2-s3\/?/, "");
  const slash = rel.indexOf("/");
  const bucket = slash === -1 ? rel : rel.slice(0, slash);
  const key = slash === -1 ? "" : decodeURIComponent(rel.slice(slash + 1));

  if (bucket !== expectedBucket) {
    return s3XmlError(404, "NoSuchBucket", `The specified bucket does not exist: ${bucket}`);
  }

  const bodyBuf = request.method === "GET" || request.method === "HEAD" ? new ArrayBuffer(0) : await request.arrayBuffer();
  const bodyBytes = new Uint8Array(bodyBuf);

  if (!(await verifySigV4(request, url, bodyBytes, accessKey, secretKey))) {
    return s3XmlError(403, "SignatureDoesNotMatch", "Invalid SigV4 signature");
  }

  if (request.method === "GET" && key === "") {
    const prefix = url.searchParams.get("prefix") ?? "";
    const cursor = url.searchParams.get("continuation-token") ?? undefined;
    const maxKeysRaw = Number(url.searchParams.get("max-keys") ?? "1000");
    const limit = Number.isFinite(maxKeysRaw) && maxKeysRaw > 0 ? Math.min(maxKeysRaw, 1000) : 1000;
    const listed = await env.PACKS_BUCKET.list({ prefix, cursor, limit });
    const contents = listed.objects
      .map(
        (obj) =>
          `<Contents><Key>${escapeXml(obj.key)}</Key><LastModified>${obj.uploaded.toISOString()}</LastModified><ETag>${escapeXml(obj.httpEtag)}</ETag><Size>${obj.size}</Size></Contents>`,
      )
      .join("");
    const nextToken =
      listed.truncated && "cursor" in listed && listed.cursor
        ? `<NextContinuationToken>${escapeXml(listed.cursor)}</NextContinuationToken>`
        : "";
    const xml = `<?xml version="1.0" encoding="UTF-8"?><ListBucketResult><Name>${escapeXml(bucket)}</Name><Prefix>${escapeXml(prefix)}</Prefix><KeyCount>${listed.objects.length}</KeyCount><MaxKeys>${limit}</MaxKeys><IsTruncated>${listed.truncated ? "true" : "false"}</IsTruncated>${nextToken}${contents}</ListBucketResult>`;
    return new Response(xml, {
      status: 200,
      headers: { "Content-Type": "application/xml" },
    });
  }

  if (key === "") {
    return s3XmlError(400, "InvalidRequest", "object key is required");
  }

  if (request.method === "HEAD") {
    const head = await env.PACKS_BUCKET.head(key);
    if (!head) {
      return s3XmlError(404, "NoSuchKey", "The specified key does not exist.");
    }
    const headers = new Headers({
      "Content-Length": String(head.size),
      ETag: head.httpEtag,
      "Last-Modified": head.uploaded.toUTCString(),
    });
    for (const [k, v] of Object.entries(head.customMetadata ?? {})) {
      headers.set(`x-amz-meta-${k}`, v);
    }
    return new Response(null, { status: 200, headers });
  }

  if (request.method === "GET") {
    const rangeHeader = request.headers.get("Range");
    if (rangeHeader) {
      const m = /^bytes=(\d+)-(\d+)$/i.exec(rangeHeader.trim());
      if (!m) {
        return s3XmlError(416, "InvalidRange", "Unsupported byte range");
      }
      const start = Number(m[1]);
      const end = Number(m[2]);
      if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || end < start) {
        return s3XmlError(416, "InvalidRange", "Invalid byte range");
      }
      const length = end - start + 1;
      const obj = await env.PACKS_BUCKET.get(key, { range: { offset: start, length } });
      if (!obj) {
        return s3XmlError(404, "NoSuchKey", "The specified key does not exist.");
      }
      if (start >= obj.size) {
        return s3XmlError(416, "InvalidRange", "Requested range not satisfiable");
      }
      const actualEnd = Math.min(end, obj.size - 1);
      const actualLength = actualEnd - start + 1;
      return new Response(obj.body, {
        status: 206,
        headers: {
          "Content-Type": obj.httpMetadata?.contentType ?? "application/octet-stream",
          "Content-Length": String(actualLength),
          "Content-Range": `bytes ${start}-${actualEnd}/${obj.size}`,
          ETag: obj.httpEtag,
          "Last-Modified": obj.uploaded.toUTCString(),
        },
      });
    }
    const obj = await env.PACKS_BUCKET.get(key);
    if (!obj) {
      return s3XmlError(404, "NoSuchKey", "The specified key does not exist.");
    }
    return new Response(obj.body, {
      status: 200,
      headers: {
        "Content-Type": obj.httpMetadata?.contentType ?? "application/octet-stream",
        "Content-Length": String(obj.size),
        ETag: obj.httpEtag,
        "Last-Modified": obj.uploaded.toUTCString(),
      },
    });
  }

  if (request.method === "PUT") {
    const customMetadata: Record<string, string> = {};
    for (const [k, v] of request.headers.entries()) {
      if (k.toLowerCase().startsWith("x-amz-meta-")) {
        customMetadata[k.slice("x-amz-meta-".length)] = v;
      }
    }
    const put = await env.PACKS_BUCKET.put(key, bodyBytes, {
      httpMetadata: {
        contentType: request.headers.get("content-type") ?? "application/octet-stream",
      },
      customMetadata,
    });
    return new Response(null, {
      status: 200,
      headers: { ETag: put.httpEtag },
    });
  }

  if (request.method === "DELETE") {
    await env.PACKS_BUCKET.delete(key);
    return new Response(null, { status: 204 });
  }

  return s3XmlError(405, "MethodNotAllowed", `Unsupported method: ${request.method}`);
}
