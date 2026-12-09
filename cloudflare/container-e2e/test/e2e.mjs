#!/usr/bin/env node
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

function parseArgs(argv) {
  const out = { mode: "live", sandboxId: null };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--mode" && i + 1 < argv.length) {
      out.mode = argv[++i];
    } else if (arg === "--sandbox" && i + 1 < argv.length) {
      out.sandboxId = argv[++i];
    } else if (arg === "-h" || arg === "--help") {
      console.log(
        "Usage: node test/e2e.mjs --mode <live|local> [--sandbox <id>]\n" +
          "\n" +
          "Live env vars:\n" +
          "  LAYERFS_E2E_CONTAINER_URL   (e.g. https://layerfs-container-e2e.<subd>.workers.dev)\n" +
          "  LAYERFS_E2E_CONTAINER_TOKEN (Bearer token for layerfs-container-e2e)\n" +
          "  LAYERFS_E2E_STORE_URL       (e.g. https://layerfs-store-e2e.<subd>.workers.dev)\n" +
          "  LAYERFS_E2E_STORE_TOKEN     (Bearer token for layerfs-store-e2e)\n" +
          "  LAYERFS_E2E_R2_ENDPOINT     (e.g. https://<acct>.r2.cloudflarestorage.com)\n" +
          "  LAYERFS_E2E_R2_BUCKET       (e.g. layerfs-e2e-packs)\n" +
          "  LAYERFS_E2E_R2_ACCESS_KEY\n" +
          "  LAYERFS_E2E_R2_SECRET_KEY\n" +
          "  LAYERFS_E2E_SLEEP_WAIT_MS   (optional, default 28000)\n",
      );
      process.exit(0);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  if (!["live", "local"].includes(out.mode)) {
    throw new Error(`--mode must be live or local, got: ${out.mode}`);
  }
  return out;
}

function requiredEnv(name) {
  const val = process.env[name]?.trim();
  if (!val) {
    throw new Error(`Missing required environment variable: ${name}`);
  }
  return val;
}

function shQuote(str) {
  return `'${str.replace(/'/g, `'\\''`)}'`;
}

function buildStoreConnectUrl({ storeWorkerUrl, storeKey, r2Endpoint, r2Bucket, r2Prefix }) {
  const parsed = new URL(storeWorkerUrl);
  const scheme = parsed.protocol === "https:" ? "cloudflare+https" : "cloudflare+http";
  const basePath = parsed.pathname.replace(/\/+$/, "");
  const params = new URLSearchParams({
    r2: r2Endpoint,
    bucket: r2Bucket,
    prefix: r2Prefix,
  });
  return `${scheme}://${parsed.host}${basePath}/stores/${encodeURIComponent(storeKey)}?${params.toString()}`;
}

function makeHttpRunner({ containerUrl, containerToken, sandboxId, sleepAfter }) {
  const base = containerUrl.replace(/\/+$/, "");
  const headers = {
    Authorization: `Bearer ${containerToken}`,
    "Content-Type": "application/json",
  };

  return {
    async bootInfo() {
      const qs = new URLSearchParams({ sandbox: sandboxId, sleepAfter });
      const res = await fetch(`${base}/boot-info?${qs.toString()}`, { headers });
      const text = await res.text();
      if (!res.ok) {
        throw new Error(`GET /boot-info failed (${res.status}): ${text}`);
      }
      return JSON.parse(text);
    },
    async exec(command, { asRoot = false, stdin = undefined, timeoutMs = 90000 } = {}) {
      const res = await fetch(`${base}/exec`, {
        method: "POST",
        headers,
        body: JSON.stringify({
          sandbox: sandboxId,
          sleepAfter,
          command,
          asRoot,
          stdin,
          timeoutMs,
        }),
      });
      const text = await res.text();
      if (!res.ok) {
        throw new Error(`POST /exec failed (${res.status}): ${text}`);
      }
      return JSON.parse(text);
    },
    async destroy() {
      const res = await fetch(`${base}/destroy`, {
        method: "POST",
        headers,
        body: JSON.stringify({ sandbox: sandboxId, sleepAfter }),
      });
      const text = await res.text();
      if (!res.ok) {
        throw new Error(`POST /destroy failed (${res.status}): ${text}`);
      }
      return JSON.parse(text);
    },
  };
}

function makeDockerRunner({ image, containerName, volumeName, extraRunArgs = [], forwardPorts = [] }) {
  let active = false;
  return {
    start() {
      try {
        execFileSync("docker", ["rm", "-f", containerName], { stdio: "ignore" });
      } catch {
        // ignore
      }
      const args = [
        "run",
        "-d",
        "--platform",
        "linux/amd64",
        "--name",
        containerName,
        "--device",
        "/dev/fuse",
        "--cap-add",
        "SYS_ADMIN",
        "--security-opt",
        "apparmor=unconfined",
        "-v",
        `${volumeName}:/workspace`,
        ...extraRunArgs,
        image,
      ];
      execFileSync("docker", args, { stdio: "inherit" });
      active = true;
      // Wait for entrypoint.sh to finish chmod /dev/fuse and chown /workspace/.layerfs
      let ready = false;
      for (let i = 0; i < 40; i++) {
        const probe = spawnSync(
          "docker",
          ["exec", containerName, "sh", "-c", "test -d /workspace/.layerfs && stat -c '%a' /dev/fuse"],
          { encoding: "utf8" },
        );
        if (probe.status === 0 && probe.stdout.trim() === "666") {
          ready = true;
          break;
        }
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 250);
      }
      if (!ready) {
        throw new Error("Local container did not become ready with /dev/fuse 0666 and /workspace/.layerfs");
      }
      for (const port of forwardPorts) {
        const relayScript = [
          `const net=require("net");`,
          `const srv=net.createServer(c=>{`,
          `const u=net.connect(${port},"host.docker.internal");`,
          `c.pipe(u);u.pipe(c);`,
          `c.on("error",()=>u.destroy());u.on("error",()=>c.destroy());`,
          `});`,
          `srv.listen(${port});`,
        ].join("");
        execFileSync("docker", ["exec", "-d", containerName, "node", "-e", relayScript], { stdio: "inherit" });
        // Wait briefly for relay port to bind
        for (let i = 0; i < 20; i++) {
          const chk = spawnSync(
            "docker",
            ["exec", containerName, "node", "-e", `require("net").connect(${port},"127.0.0.1").on("connect",()=>process.exit(0)).on("error",()=>process.exit(1))`],
            { stdio: "ignore" },
          );
          if (chk.status === 0) break;
          Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 100);
        }
      }
    },
    stop({ removeVolume = false } = {}) {
      if (active) {
        try {
          execFileSync("docker", ["rm", "-f", containerName], { stdio: "ignore" });
        } catch {
          // ignore
        }
        active = false;
      }
      if (removeVolume) {
        try {
          execFileSync("docker", ["volume", "rm", "-f", volumeName], { stdio: "ignore" });
        } catch {
          // ignore
        }
      }
    },
    async bootInfo() {
      const res = await this.exec(
        [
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
      );
      assert.equal(res.exitCode, 0, `bootInfo failed: ${res.stderr}`);
      return { ok: true, info: JSON.parse(res.stdout) };
    },
    async exec(command, { asRoot = false, stdin = undefined, timeoutMs = 90000 } = {}) {
      const t0 = Date.now();
      const args = [
        "exec",
        ...(stdin !== undefined ? ["-i"] : []),
        "-u",
        asRoot ? "root" : "agent",
        "-e",
        "LAYERFS_ROOT=/workspace/.layerfs",
        "-e",
        "LAYERFS_AUTHOR=agent",
        "-e",
        `HOME=${asRoot ? "/root" : "/home/agent"}`,
        containerName,
        "/bin/bash",
        "-lc",
        command,
      ];
      const res = spawnSync("docker", args, {
        input: stdin,
        encoding: "utf8",
        timeout: timeoutMs,
        maxBuffer: 16 * 1024 * 1024,
      });
      return {
        ok: res.status === 0,
        exitCode: res.status ?? 1,
        stdout: res.stdout ?? "",
        stderr: res.stderr ?? "",
        duration_ms: Date.now() - t0,
      };
    },
  };
}

function mustExec(res, label) {
  if (!res.ok || res.exitCode !== 0) {
    throw new Error(
      `${label} failed (exitCode=${res.exitCode}):\nSTDOUT: ${res.stdout}\nSTDERR: ${res.stderr}`,
    );
  }
  return res;
}

async function measureDoHealthRtt(storeWorkerUrl, storeKey, storeToken, samples = 7) {
  const url = `${storeWorkerUrl.replace(/\/+$/, "")}/stores/${encodeURIComponent(storeKey)}/v1/health`;
  const rtts = [];
  let lastBody = null;
  for (let i = 0; i < samples; i++) {
    const t0 = performance.now();
    const res = await fetch(url, {
      headers: { Authorization: `Bearer ${storeToken}` },
    });
    lastBody = await res.json();
    const dt = performance.now() - t0;
    if (!res.ok) {
      throw new Error(`DO health check failed (${res.status}): ${JSON.stringify(lastBody)}`);
    }
    if (i >= 1) {
      rtts.push(Math.round(dt * 100) / 100);
    }
  }
  const sorted = [...rtts].sort((a, b) => a - b);
  return {
    samples_ms: rtts,
    p50_ms: sorted[Math.floor((sorted.length - 1) / 2)],
    max_ms: sorted[sorted.length - 1],
    last_reply: lastBody,
  };
}

async function runSuite({ runner, storeWorkerUrl, driverStoreUrl, storeToken, r2Endpoint, r2Bucket, r2AccessKey, r2SecretKey, mode, sleepWaitMs, localRestart }) {
  const runId = `${Date.now().toString(36)}-${crypto.randomBytes(3).toString("hex")}`;
  const storeName = "cfstore";
  const storeKey = `e2e-ctr-${runId}`;
  const r2Prefix = `container-e2e/${storeKey}/`;
  const connectUrl = buildStoreConnectUrl({
    storeWorkerUrl,
    storeKey,
    r2Endpoint,
    r2Bucket,
    r2Prefix,
  });
  const passwordPayload = `${storeToken}\n${r2SecretKey}\n`;

  console.log(`\n=== LayerFS Container E2E (${mode}) runId=${runId} ===`);
  console.log(`Store worker: ${storeWorkerUrl} (storeKey=${storeKey}, r2Prefix=${r2Prefix})`);

  // 1. Check initial container boot environment
  const boot1 = await runner.bootInfo();
  console.log("Boot 1 info:", JSON.stringify(boot1.info, null, 2));
  assert.match(boot1.info.id, /uid=1000\(agent\)/, "must run as non-root agent");
  assert.match(boot1.info.dev_fuse, /crw-rw-rw-/, "/dev/fuse must be 0666");
  assert.match(boot1.info.fusermount3, /^-rws/, "fusermount3 must be setuid root");
  assert.match(boot1.info.workspace_df, /\bext4\b/, "/workspace must be on ext4");

  // 2. Measure DO RTT from inside the container (if live) and from driver
  const hostRtt = await measureDoHealthRtt(driverStoreUrl || storeWorkerUrl, storeKey, storeToken);
  console.log("Driver -> DO /v1/health RTT:", JSON.stringify(hostRtt));

  const ctrRttCmd = `node -e '
    (async () => {
      const url = ${JSON.stringify(`${storeWorkerUrl.replace(/\/+$/, "")}/stores/${encodeURIComponent(storeKey)}/v1/health`)};
      const tok = ${JSON.stringify(storeToken)};
      const rtts = [];
      let last = null;
      for (let i = 0; i < 8; i++) {
        const t0 = performance.now();
        const r = await fetch(url, { headers: { Authorization: "Bearer " + tok } });
        last = await r.json();
        const dt = Math.round((performance.now() - t0) * 100) / 100;
        if (i >= 1) rtts.push(dt);
      }
      const s = [...rtts].sort((a,b) => a - b);
      console.log(JSON.stringify({ samples_ms: rtts, p50_ms: s[Math.floor((s.length-1)/2)], max_ms: s[s.length-1], last }));
    })().catch(e => { console.error(e); process.exit(1); });
  '`;
  const ctrRttRes = mustExec(await runner.exec(ctrRttCmd), "container DO RTT probe");
  console.log("Container -> DO /v1/health RTT:", ctrRttRes.stdout.trim());

  // 3. Init home, set daemon path, connect cloudflare Store, attach linux-host
  mustExec(await runner.exec("layerfs home init --json"), "home init");
  mustExec(
    await runner.exec("layerfs machine update linux-host --daemon /usr/local/bin/layerfs-daemon --json"),
    "machine update linux-host",
  );
  mustExec(
    await runner.exec(
      `layerfs store connect ${shQuote(storeName)} ${shQuote(connectUrl)} --user ${shQuote(r2AccessKey)} --password-stdin --json`,
      { stdin: passwordPayload },
    ),
    "store connect",
  );
  mustExec(
    await runner.exec(`layerfs store attach ${shQuote(storeName)} --machine linux-host --json`),
    "store attach linux-host",
  );

  // 4. Create seed project, fork branch, mount --host via FUSE
  const bigSeed = Buffer.alloc(320 * 1024, 0x41); // 320 KiB -> forces multi-pack / chunked R2 objects
  for (let i = 0; i < bigSeed.length; i++) {
    bigSeed[i] = (i * 31 + 7) & 0xff;
  }
  const expectedBigSha = crypto.createHash("sha256").update(bigSeed).digest("hex");

  const seedCmd = [
    "rm -rf /tmp/seed-app && mkdir -p /tmp/seed-app/nested",
    `printf 'hello-layerfs-seed\\n' > /tmp/seed-app/README.md`,
    `printf 'nested-v1\\n' > /tmp/seed-app/nested/config.txt`,
    `node -e 'const b=Buffer.alloc(320*1024);for(let i=0;i<b.length;i++)b[i]=(i*31+7)&255;require("fs").writeFileSync("/tmp/seed-app/blob.bin",b)'`,
  ].join(" && ");
  mustExec(await runner.exec(seedCmd), "seed source dir");

  mustExec(
    await runner.exec(`layerfs project init ${shQuote(`${storeName}/app`)} /tmp/seed-app --json`),
    "project init",
  );
  mustExec(
    await runner.exec(`layerfs branch fork ${shQuote(`${storeName}/app`)} feature main --json`),
    "branch fork",
  );

  const tMount0 = Date.now();
  const mountRes = mustExec(
    await runner.exec(
      `layerfs workspace mount ${shQuote(`${storeName}/app`)} feature --host --name ws1 --json`,
    ),
    "workspace mount --host (ws1)",
  );
  const mountInfo = JSON.parse(mountRes.stdout.trim());
  const mountPath = mountInfo.path;
  console.log(`Mounted ws1 at ${mountPath} in ${Date.now() - tMount0} ms`);
  assert.equal(mountInfo.workspace, "host:ws1");

  // 5. Verify FUSE read + write + commit under real Container-to-DO latency
  const updatedPayload = `updated-in-container-${runId}\n`;
  const bigWrite = Buffer.alloc(350 * 1024);
  for (let i = 0; i < bigWrite.length; i++) {
    bigWrite[i] = (i * 17 + 13) & 0xff;
  }
  const expectedBigWriteSha = crypto.createHash("sha256").update(bigWrite).digest("hex");

  const rwVerifyCmd = `node -e '
    const fs = require("fs");
    const crypto = require("crypto");
    const p = ${JSON.stringify(mountPath)};
    const tRead0 = performance.now();
    const readme = fs.readFileSync(p + "/README.md", "utf8");
    const nested = fs.readFileSync(p + "/nested/config.txt", "utf8");
    const blobSha = crypto.createHash("sha256").update(fs.readFileSync(p + "/blob.bin")).digest("hex");
    const warmReadMs = Math.round((performance.now() - tRead0) * 100) / 100;
    if (readme !== "hello-layerfs-seed\\n") throw new Error("unexpected README: " + readme);
    if (nested !== "nested-v1\\n") throw new Error("unexpected nested: " + nested);
    if (blobSha !== ${JSON.stringify(expectedBigSha)}) throw new Error("blob sha mismatch: " + blobSha);

    fs.mkdirSync(p + "/dir1/sub", { recursive: true });
    fs.writeFileSync(p + "/README.md", ${JSON.stringify(updatedPayload)});
    fs.writeFileSync(p + "/dir1/sub/note.txt", "persisted-across-sleep\\n");
    const lw = Buffer.alloc(350 * 1024);
    for (let i = 0; i < lw.length; i++) lw[i] = (i * 17 + 13) & 255;
    fs.writeFileSync(p + "/dir1/large.bin", lw);
    const warmVerify = fs.readFileSync(p + "/dir1/sub/note.txt", "utf8");
    if (warmVerify !== "persisted-across-sleep\\n") throw new Error("warm readback failed");
    console.log(JSON.stringify({ warmReadMs, blobSha }));
  '`;
  const rwRes = mustExec(await runner.exec(rwVerifyCmd), "FUSE read/write");
  console.log("FUSE warm read/write:", rwRes.stdout.trim());

  const tCommit0 = Date.now();
  const commitRes = mustExec(
    await runner.exec(
      `layerfs workspace commit host:ws1 -m ${shQuote(`container-commit-${runId}`)} --json`,
    ),
    "workspace commit",
  );
  const commitMs = Date.now() - tCommit0;
  const commitJson = JSON.parse(commitRes.stdout.trim());
  console.log(`workspace commit completed in ${commitMs} ms:`, JSON.stringify(commitJson));
  assert.ok(commitJson.commit, "commit id must be returned");

  mustExec(await runner.exec("layerfs workspace unmount host:ws1 --json"), "workspace unmount ws1");

  // Trigger DO GC (grace_ms=0) and confirm it completes without errors before sleep/rehydrate
  const gcBase = (driverStoreUrl || storeWorkerUrl).replace(/\/+$/, "");
  const gcStartRes = await fetch(`${gcBase}/stores/${encodeURIComponent(storeKey)}/v1/gc/run`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${storeToken}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ grace_ms: 0 }),
  });
  const gcStartText = await gcStartRes.text();
  assert.equal(gcStartRes.status, 200, `POST /v1/gc/run failed (${gcStartRes.status}): ${gcStartText}`);
  let gcStatus = null;
  const gcDeadline = Date.now() + 20000;
  while (Date.now() < gcDeadline) {
    const stRes = await fetch(`${gcBase}/stores/${encodeURIComponent(storeKey)}/v1/gc/status`, {
      headers: { Authorization: `Bearer ${storeToken}` },
    });
    const stText = await stRes.text();
    assert.equal(stRes.status, 200, `GET /v1/gc/status failed (${stRes.status}): ${stText}`);
    gcStatus = JSON.parse(stText);
    if (gcStatus.state === "idle") {
      break;
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  assert.equal(gcStatus?.state, "idle", `GC did not finish cleanly: ${JSON.stringify(gcStatus)}`);
  assert.equal(gcStatus?.last_error ?? null, null, `GC recorded error: ${JSON.stringify(gcStatus)}`);
  console.log("DO /v1/gc/run verified idle:", JSON.stringify(gcStatus));

  // 6. Trigger container sleep / ephemeral disk wipe
  if (mode === "live") {
    console.log(`Waiting ${sleepWaitMs} ms for container sleepAfter wipe...`);
    await new Promise((r) => setTimeout(r, sleepWaitMs));
  } else {
    await localRestart();
  }

  // 7. Boot fresh container instance, verify disk wiped + boot_id changed (when live or new VM)
  const boot2 = await runner.bootInfo();
  console.log("Boot 2 info:", JSON.stringify(boot2.info, null, 2));
  if (mode === "live") {
    assert.notEqual(
      boot2.info.boot_id,
      boot1.info.boot_id,
      "live container did not sleep/restart (boot_id unchanged)",
    );
  }
  assert.match(
    boot2.info.layerfs_dir,
    /total 0|No such file|\.\s*$/,
    `expected empty /workspace/.layerfs after wipe, got: ${boot2.info.layerfs_dir}`,
  );
  const checkWipe = mustExec(
    await runner.exec("test ! -e /workspace/.layerfs/home.json && echo wiped"),
    "verify /workspace/.layerfs wiped",
  );
  assert.equal(checkWipe.stdout.trim(), "wiped");

  // 8. Reconnect from wiped container, cold-rehydrate catalog + R2 cache, remount & verify byte-for-byte
  const tRehydrate0 = Date.now();
  mustExec(await runner.exec("layerfs home init --json"), "post-sleep home init");
  mustExec(
    await runner.exec("layerfs machine update linux-host --daemon /usr/local/bin/layerfs-daemon --json"),
    "post-sleep machine update",
  );
  const reconnectRes = mustExec(
    await runner.exec(
      `layerfs store connect ${shQuote(storeName)} ${shQuote(connectUrl)} --user ${shQuote(r2AccessKey)} --password-stdin --json`,
      { stdin: passwordPayload },
    ),
    "post-sleep store connect",
  );
  const reconnectJson = JSON.parse(reconnectRes.stdout.trim());
  console.log("Post-sleep store connect:", JSON.stringify(reconnectJson));
  assert.ok(
    Array.isArray(reconnectJson.projects) && reconnectJson.projects.includes("app"),
    "store connect must discover existing project 'app' from DO",
  );

  mustExec(
    await runner.exec(`layerfs store attach ${shQuote(storeName)} --machine linux-host --json`),
    "post-sleep store attach",
  );

  const remountRes = mustExec(
    await runner.exec(
      `layerfs workspace mount ${shQuote(`${storeName}/app`)} feature --host --name ws2 --json`,
    ),
    "post-sleep workspace mount --host (ws2)",
  );
  const remountInfo = JSON.parse(remountRes.stdout.trim());
  const remountPath = remountInfo.path;
  const rehydrateMs = Date.now() - tRehydrate0;
  console.log(`Cold rehydrate + remount ws2 at ${remountPath} in ${rehydrateMs} ms`);

  const readbackCmd = `node -e '
    const fs = require("fs");
    const crypto = require("crypto");
    const p = ${JSON.stringify(remountPath)};
    const t0 = performance.now();
    const readme = fs.readFileSync(p + "/README.md", "utf8");
    const nested = fs.readFileSync(p + "/nested/config.txt", "utf8");
    const note = fs.readFileSync(p + "/dir1/sub/note.txt", "utf8");
    const seedSha = crypto.createHash("sha256").update(fs.readFileSync(p + "/blob.bin")).digest("hex");
    const largeSha = crypto.createHash("sha256").update(fs.readFileSync(p + "/dir1/large.bin")).digest("hex");
    const coldReadMs = Math.round((performance.now() - t0) * 100) / 100;
    const tWarm0 = performance.now();
    const largeWarmSha = crypto.createHash("sha256").update(fs.readFileSync(p + "/dir1/large.bin")).digest("hex");
    const warmReadMs = Math.round((performance.now() - tWarm0) * 100) / 100;

    if (readme !== ${JSON.stringify(updatedPayload)}) throw new Error("README mismatch: " + readme);
    if (nested !== "nested-v1\\n") throw new Error("nested mismatch: " + nested);
    if (note !== "persisted-across-sleep\\n") throw new Error("note mismatch: " + note);
    if (seedSha !== ${JSON.stringify(expectedBigSha)}) throw new Error("seed blob sha mismatch");
    if (largeSha !== ${JSON.stringify(expectedBigWriteSha)}) throw new Error("large blob sha mismatch");
    if (largeWarmSha !== ${JSON.stringify(expectedBigWriteSha)}) throw new Error("large warm sha mismatch");
    console.log(JSON.stringify({ ok: true, coldReadMs, warmReadMs, seedSha, largeSha }));
  '`;
  const readbackRes = mustExec(await runner.exec(readbackCmd), "post-sleep byte-for-byte readback");
  console.log("Post-sleep byte-for-byte readback:", readbackRes.stdout.trim());

  mustExec(await runner.exec("layerfs workspace unmount host:ws2 --json"), "workspace unmount ws2");
  console.log(`\nPASS: LayerFS Container E2E (${mode}) verified!`);
}

async function allocatePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

async function startEphemeralWranglerDev() {
  const thisDir = path.dirname(fileURLToPath(import.meta.url));
  const workerDir = path.resolve(thisDir, "../../worker");
  const wranglerBin = path.join(workerDir, "node_modules", ".bin", "wrangler");
  if (!fs.existsSync(wranglerBin)) {
    throw new Error(`wrangler binary not found at ${wranglerBin}; run: npm --prefix cloudflare/worker ci`);
  }

  const runDir = fs.mkdtempSync(path.join(os.tmpdir(), "layerfs-ctr-wrangler-"));
  const persistDir = path.join(runDir, "persist");
  fs.mkdirSync(persistDir, { recursive: true });
  fs.symlinkSync(path.join(workerDir, "tsconfig.json"), path.join(runDir, "tsconfig.json"));

  const r2Bucket = "layerfs-packs";
  const r2AccessKey = "layerfs-local-ak";
  const r2SecretKey = "layerfs-local-sk";
  const storeToken = `layerfs-local-e2e-${crypto.randomBytes(8).toString("hex")}`;

  const cfg = JSON.parse(fs.readFileSync(path.join(workerDir, "wrangler.jsonc"), "utf8"));
  cfg.main = path.relative(runDir, path.join(workerDir, "src", "index.ts"));
  cfg.r2_buckets = cfg.r2_buckets || [{ binding: "PACKS_BUCKET", bucket_name: r2Bucket }];
  cfg.r2_buckets[0].bucket_name = r2Bucket;
  cfg.r2_buckets[0].local_dev = {
    experimental_s3_credentials: {
      accessKeyId: r2AccessKey,
      secretAccessKey: r2SecretKey,
    },
  };
  const cfgPath = path.join(runDir, "wrangler.jsonc");
  fs.writeFileSync(cfgPath, JSON.stringify(cfg, null, 2));

  const port = await allocatePort();
  const logPath = path.join(runDir, "wrangler.log");
  const logFd = fs.openSync(logPath, "w");

  const env = {
    ...process.env,
    NODE_OPTIONS: `--dns-result-order=ipv4first${process.env.NODE_OPTIONS ? ` ${process.env.NODE_OPTIONS}` : ""}`,
  };
  const child = spawn(
    wranglerBin,
    [
      "dev",
      "--local",
      "--config",
      cfgPath,
      "--ip",
      "0.0.0.0",
      "--port",
      String(port),
      "--persist-to",
      persistDir,
      "--var",
      `LAYERFS_AUTH_TOKEN:${storeToken}`,
      "--var",
      "LAYERFS_GC_GRACE_MS:0",
    ],
    {
      cwd: workerDir,
      env,
      stdio: ["ignore", logFd, logFd],
      detached: true,
    },
  );
  fs.closeSync(logFd);

  let exited = false;
  child.once("exit", () => {
    exited = true;
  });

  const stop = async () => {
    if (!exited && child.pid) {
      try {
        process.kill(-child.pid, "SIGTERM");
      } catch {
        try {
          child.kill("SIGTERM");
        } catch {
          // ignore
        }
      }
      const killDeadline = Date.now() + 3000;
      while (!exited && Date.now() < killDeadline) {
        await new Promise((r) => setTimeout(r, 100));
      }
      if (!exited && child.pid) {
        try {
          process.kill(-child.pid, "SIGKILL");
        } catch {
          // ignore
        }
      }
    }
    fs.rmSync(runDir, { recursive: true, force: true });
  };

  const readinessUrl = `http://127.0.0.1:${port}/stores/readiness/v1/health`;
  const deadline = Date.now() + 45000;
  let ready = false;
  while (Date.now() < deadline) {
    if (exited) {
      const log = fs.existsSync(logPath) ? fs.readFileSync(logPath, "utf8") : "";
      await stop();
      throw new Error(`ephemeral wrangler dev exited early:\n${log}`);
    }
    try {
      const res = await fetch(readinessUrl, {
        headers: { Authorization: `Bearer ${storeToken}` },
      });
      if (res.status === 200) {
        ready = true;
        break;
      }
    } catch {
      // retry
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  if (!ready) {
    const log = fs.existsSync(logPath) ? fs.readFileSync(logPath, "utf8") : "";
    await stop();
    throw new Error(`ephemeral wrangler dev did not become ready on 127.0.0.1:${port}:\n${log}`);
  }

  console.log(`Started ephemeral wrangler dev on 127.0.0.1:${port}`);
  return {
    storeWorkerUrl: `http://localhost:${port}`,
    driverStoreUrl: `http://127.0.0.1:${port}`,
    storeToken,
    r2Endpoint: `http://localhost:${port}/cdn-cgi/local/r2/s3`,
    r2Bucket,
    r2AccessKey,
    r2SecretKey,
    stop,
  };
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.mode === "live") {
    const containerUrl = requiredEnv("LAYERFS_E2E_CONTAINER_URL");
    const containerToken = requiredEnv("LAYERFS_E2E_CONTAINER_TOKEN");
    const storeWorkerUrl = requiredEnv("LAYERFS_E2E_STORE_URL");
    const storeToken = requiredEnv("LAYERFS_E2E_STORE_TOKEN");
    const r2Endpoint = requiredEnv("LAYERFS_E2E_R2_ENDPOINT");
    const r2Bucket = requiredEnv("LAYERFS_E2E_R2_BUCKET");
    const r2AccessKey = requiredEnv("LAYERFS_E2E_R2_ACCESS_KEY");
    const r2SecretKey = requiredEnv("LAYERFS_E2E_R2_SECRET_KEY");
    const sleepAfter = process.env.LAYERFS_E2E_SLEEP_AFTER?.trim() || "15s";
    const sleepWaitMs = Number(process.env.LAYERFS_E2E_SLEEP_WAIT_MS || "28000");
    const sandboxId = args.sandboxId || `layerfs-e2e-${Date.now().toString(36)}`;

    const runner = makeHttpRunner({ containerUrl, containerToken, sandboxId, sleepAfter });
    await runSuite({
      runner,
      storeWorkerUrl,
      storeToken,
      r2Endpoint,
      r2Bucket,
      r2AccessKey,
      r2SecretKey,
      mode: "live",
      sleepWaitMs,
    });
  } else {
    const image = process.env.LAYERFS_E2E_IMAGE?.trim() || "layerfs-container-e2e:local";
    const ephemeral = process.env.LAYERFS_E2E_STORE_URL?.trim()
      ? null
      : await startEphemeralWranglerDev();

    const storeWorkerUrl = ephemeral ? ephemeral.storeWorkerUrl : requiredEnv("LAYERFS_E2E_STORE_URL");
    const driverStoreUrl = ephemeral
      ? ephemeral.driverStoreUrl
      : process.env.LAYERFS_E2E_DRIVER_STORE_URL?.trim() || storeWorkerUrl;
    const storeToken = ephemeral ? ephemeral.storeToken : requiredEnv("LAYERFS_E2E_STORE_TOKEN");
    const r2Endpoint = ephemeral ? ephemeral.r2Endpoint : requiredEnv("LAYERFS_E2E_R2_ENDPOINT");
    const r2Bucket = ephemeral ? ephemeral.r2Bucket : requiredEnv("LAYERFS_E2E_R2_BUCKET");
    const r2AccessKey = ephemeral ? ephemeral.r2AccessKey : requiredEnv("LAYERFS_E2E_R2_ACCESS_KEY");
    const r2SecretKey = ephemeral ? ephemeral.r2SecretKey : requiredEnv("LAYERFS_E2E_R2_SECRET_KEY");

    const id = Date.now().toString(36);
    const forwardPorts = new Set();
    for (const rawUrl of [storeWorkerUrl, r2Endpoint]) {
      const u = new URL(rawUrl);
      if (u.hostname === "localhost" || u.hostname === "127.0.0.1") {
        const p = Number(u.port || (u.protocol === "https:" ? 443 : 80));
        if (Number.isInteger(p) && p > 0) {
          forwardPorts.add(p);
        }
      }
    }
    const runner = makeDockerRunner({
      image,
      containerName: `layerfs-ctr-e2e-${id}`,
      volumeName: `layerfs-ctr-ws-${id}`,
      extraRunArgs: ["--add-host=host.docker.internal:host-gateway"],
      forwardPorts: [...forwardPorts],
    });
    try {
      runner.start();
      await runSuite({
        runner,
        storeWorkerUrl,
        driverStoreUrl,
        storeToken,
        r2Endpoint,
        r2Bucket,
        r2AccessKey,
        r2SecretKey,
        mode: "local",
        sleepWaitMs: 0,
        localRestart: async () => {
          console.log("Simulating container sleep/disk wipe by recreating local container + fresh volume...");
          runner.stop({ removeVolume: true });
          runner.start();
        },
      });
    } finally {
      runner.stop({ removeVolume: true });
      if (ephemeral) {
        await ephemeral.stop();
      }
    }
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
