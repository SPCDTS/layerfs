import { logEvent, verifyBearerAuth } from "./auth";
import { LayerfsStoreDO } from "./do";
import { VALID_LOCATION_HINTS, WorkerEnv } from "./types";

export { LayerfsStoreDO };

interface ParsedRoute {
  storeKey: string;
  v1Path: string;
}

function parseStoreRoute(request: Request): ParsedRoute | null {
  const url = new URL(request.url);
  const path = url.pathname;

  const pathMatch = /^\/stores\/([^/]+)(\/v1\/.*)$/.exec(path);
  if (pathMatch) {
    return {
      storeKey: decodeURIComponent(pathMatch[1]),
      v1Path: pathMatch[2],
    };
  }

  const headerStore = request.headers.get("X-Layerfs-Store");
  if (headerStore && headerStore.trim().length > 0 && path.startsWith("/v1/")) {
    return {
      storeKey: headerStore.trim(),
      v1Path: path,
    };
  }

  return null;
}

function errorJson(status: number, code: string, message: string): Response {
  return new Response(JSON.stringify({ error: { code, message } }), {
    status,
    headers: {
      "Content-Type": "application/json",
      "X-Layerfs-Seq": "0",
      "X-Layerfs-Incarnation": "0",
    },
  });
}

function resolveLocationHint(
  request: Request,
  env: WorkerEnv,
): { hint?: DurableObjectLocationHint; error?: string } {
  const headerRaw = request.headers.get("X-Layerfs-Location-Hint");
  if (headerRaw !== null) {
    const normalized = headerRaw.trim().toLowerCase();
    if (!VALID_LOCATION_HINTS.has(normalized)) {
      return {
        error: `invalid X-Layerfs-Location-Hint '${headerRaw.trim()}'; expected one of wnam|enam|sam|weur|eeur|apac|oc|afr|me`,
      };
    }
    return { hint: normalized as DurableObjectLocationHint };
  }
  const envRaw = env.LAYERFS_DEFAULT_LOCATION_HINT;
  if (typeof envRaw === "string" && envRaw.trim().length > 0) {
    const normalized = envRaw.trim().toLowerCase();
    if (VALID_LOCATION_HINTS.has(normalized)) {
      return { hint: normalized as DurableObjectLocationHint };
    }
    logEvent("warn", "invalid_default_location_hint", { value: envRaw.trim() });
  }
  return {};
}

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    const startMs = Date.now();
    const url = new URL(request.url);

    const authorized = await verifyBearerAuth(request, env);
    if (!authorized) {
      logEvent("warn", "auth_rejected", {
        method: request.method,
        path: url.pathname,
      });
      return errorJson(401, "unauthorized", "invalid or missing bearer token");
    }

    const route = parseStoreRoute(request);
    if (!route) {
      return errorJson(
        400,
        "invalid_route",
        "expected /stores/<storeKey>/v1/... or X-Layerfs-Store header with /v1/...",
      );
    }

    if (route.storeKey.length === 0 || route.storeKey.length > 256) {
      return errorJson(400, "invalid_input", "invalid storeKey");
    }

    const loc = resolveLocationHint(request, env);
    if (loc.error) {
      return errorJson(400, "invalid_input", loc.error);
    }

    const doId = env.STORE_DO.idFromName(route.storeKey);
    const stub = loc.hint
      ? env.STORE_DO.get(doId, { locationHint: loc.hint })
      : env.STORE_DO.get(doId);

    const forwardUrl = new URL(request.url);
    forwardUrl.pathname = route.v1Path;

    const forwarded = new Request(forwardUrl.toString(), request);
    const response = await stub.fetch(forwarded);

    logEvent("info", "store_request", {
      method: request.method,
      storeKey: route.storeKey,
      path: route.v1Path,
      status: response.status,
      duration_ms: Date.now() - startMs,
    });

    return response;
  },
} satisfies ExportedHandler<WorkerEnv>;
