import { getSandbox, Sandbox } from "@cloudflare/sandbox";
import { handleR2S3Request } from "./r2_s3";

export { Sandbox };

interface Env {
  Sandbox: DurableObjectNamespace<Sandbox>;
  PACKS_BUCKET: R2Bucket;
  E2E_AUTH_TOKEN?: string;
  R2_E2E_ACCESS_KEY?: string;
  R2_E2E_SECRET_KEY?: string;
  R2_E2E_BUCKET?: string;
}

const TEXT_ENCODER = new TextEncoder();

async function verifyBearerAuth(request: Request, env: Env): Promise<boolean> {
  const expected = env.E2E_AUTH_TOKEN;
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
  const [providedHash, expectedHash] = await Promise.all([
    crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(match[1])),
    crypto.subtle.digest("SHA-256", TEXT_ENCODER.encode(expected)),
  ]);
  return crypto.subtle.timingSafeEqual(providedHash, expectedHash);
}

function encodeBase64Utf8(text: string): string {
  const bytes = TEXT_ENCODER.encode(text);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function buildContainerRunner(opts: {
  command: string;
  asRoot: boolean;
  stdin?: string;
  timeoutMs: number;
}): string {
  const cmdB64 = encodeBase64Utf8(opts.command);
  const stdinB64 = opts.stdin !== undefined ? encodeBase64Utf8(opts.stdin) : "";
  const runnerJs = `
const cp = require("node:child_process");
const cmd = Buffer.from(${JSON.stringify(cmdB64)}, "base64").toString("utf8");
const hasStdin = ${opts.stdin !== undefined ? "true" : "false"};
const stdinBuf = hasStdin ? Buffer.from(${JSON.stringify(stdinB64)}, "base64") : undefined;
const file = ${opts.asRoot ? '"/bin/bash"' : '"/bin/su"'};
const args = ${opts.asRoot ? '["-lc", cmd]' : '["-s", "/bin/bash", "agent", "-c", cmd]'};
const res = cp.spawnSync(file, args, {
  input: stdinBuf,
  encoding: "utf8",
  timeout: ${Math.max(1000, Math.min(opts.timeoutMs, 180000))},
  maxBuffer: 16 * 1024 * 1024,
  env: {
    PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    HOME: ${opts.asRoot ? '"/root"' : '"/home/agent"'},
    USER: ${opts.asRoot ? '"root"' : '"agent"'},
    LAYERFS_ROOT: "/workspace/.layerfs",
    LAYERFS_CALLER: "agent",
    TERM: "xterm-256color"
  }
});
console.log(JSON.stringify({
  exitCode: res.status ?? (res.error ? 1 : 0),
  signal: res.signal ?? null,
  stdout: res.stdout ?? "",
  stderr: res.stderr ?? "",
  error: res.error ? String(res.error) : null
}));
`;
  const runnerB64 = encodeBase64Utf8(runnerJs);
  return `node -e "eval(Buffer.from('${runnerB64}','base64').toString('utf8'))"`;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    if (url.pathname === "/health" && request.method === "GET") {
      return Response.json({ ok: true, service: "layerfs-container-e2e" });
    }

    if (url.pathname === "/r2-s3" || url.pathname.startsWith("/r2-s3/")) {
      return handleR2S3Request(request, env);
    }

    if (!(await verifyBearerAuth(request, env))) {
      return Response.json(
        { error: { code: "unauthorized", message: "invalid or missing bearer token" } },
        { status: 401 },
      );
    }

    if (url.pathname === "/boot-info" && request.method === "GET") {
      const sandboxId = url.searchParams.get("sandbox") ?? "layerfs-e2e";
      const sleepAfter = url.searchParams.get("sleepAfter") ?? "15s";
      const sandbox = getSandbox(env.Sandbox, sandboxId, { sleepAfter });
      const cmd = buildContainerRunner({
        command: [
          `node -e 'const fs=require("fs"),cp=require("child_process");`,
          `const r=c=>{try{return cp.execSync(c,{encoding:"utf8"}).trim()}catch(e){return String(e)}};`,
          `console.log(JSON.stringify({`,
          `boot_id:fs.readFileSync("/proc/sys/kernel/random/boot_id","utf8").trim(),`,
          `uptime:fs.readFileSync("/proc/uptime","utf8").trim(),`,
          `id:r("id"),`,
          `dev_fuse:r("ls -la /dev/fuse"),`,
          `fusermount3:r("ls -la /usr/bin/fusermount3"),`,
          `workspace_df:r("df -T /workspace"),`,
          `layerfs_dir:r("ls -la /workspace/.layerfs 2>&1 || true"),`,
          `layerfs_version:r("layerfs --version")`,
          `}))'`,
        ].join(" "),
        asRoot: false,
        timeoutMs: 30000,
      });
      const t0 = Date.now();
      const execRes = await sandbox.exec(cmd, { timeout: 45000 });
      if (!execRes.success) {
        return Response.json({ ok: false, duration_ms: Date.now() - t0, execRes }, { status: 500 });
      }
      const outer = JSON.parse(execRes.stdout) as {
        exitCode: number;
        stdout: string;
        stderr: string;
      };
      return Response.json({
        ok: outer.exitCode === 0,
        sandboxId,
        sleepAfter,
        duration_ms: Date.now() - t0,
        info: outer.exitCode === 0 ? JSON.parse(outer.stdout) : outer,
      });
    }

    if (url.pathname === "/exec" && request.method === "POST") {
      const body = (await request.json()) as {
        sandbox?: string;
        sleepAfter?: string;
        command: string;
        asRoot?: boolean;
        stdin?: string;
        timeoutMs?: number;
      };
      if (!body.command || typeof body.command !== "string") {
        return Response.json({ error: { code: "invalid_input", message: "missing command" } }, { status: 400 });
      }
      const sandboxId = body.sandbox ?? "layerfs-e2e";
      const sleepAfter = body.sleepAfter ?? "15s";
      const timeoutMs = body.timeoutMs ?? 60000;
      const sandbox = getSandbox(env.Sandbox, sandboxId, { sleepAfter });
      const cmd = buildContainerRunner({
        command: body.command,
        asRoot: body.asRoot === true,
        stdin: body.stdin,
        timeoutMs,
      });
      const t0 = Date.now();
      const execRes = await sandbox.exec(cmd, { timeout: timeoutMs + 15000 });
      const duration_ms = Date.now() - t0;
      console.log(
        JSON.stringify({
          event: "container_exec",
          sandboxId,
          asRoot: body.asRoot === true,
          success: execRes.success,
          duration_ms,
        }),
      );
      if (!execRes.success) {
        return Response.json({ ok: false, duration_ms, execRes }, { status: 500 });
      }
      const parsed = JSON.parse(execRes.stdout) as {
        exitCode: number;
        signal: string | null;
        stdout: string;
        stderr: string;
        error: string | null;
      };
      return Response.json({
        ok: parsed.exitCode === 0,
        sandboxId,
        duration_ms,
        ...parsed,
      });
    }

    if (url.pathname === "/destroy" && request.method === "POST") {
      const body = (await request.json().catch(() => ({}))) as {
        sandbox?: string;
        sleepAfter?: string;
      };
      const sandboxId = body.sandbox ?? "layerfs-e2e";
      const sleepAfter = body.sleepAfter ?? "15s";
      const sandbox = getSandbox(env.Sandbox, sandboxId, { sleepAfter });
      await sandbox.destroy();
      return Response.json({ ok: true, sandboxId, destroyed: true });
    }

    return Response.json({ error: { code: "not_found", message: "unknown route" } }, { status: 404 });
  },
} satisfies ExportedHandler<Env>;
