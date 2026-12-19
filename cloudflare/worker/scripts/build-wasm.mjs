#!/usr/bin/env node
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const workerDir = path.resolve(scriptDir, "..");
const repoRoot = path.resolve(workerDir, "..", "..");
const destWasm = path.join(workerDir, "src", "layerfs_cloudflare_wasm.wasm");

const extraBins = [
  path.join(os.homedir(), ".cargo", "bin"),
  "/usr/local/cargo/bin",
].filter((dir) => fs.existsSync(dir));

const env = {
  ...process.env,
  PATH: [...extraBins, process.env.PATH ?? ""].filter(Boolean).join(path.delimiter),
};

function selectToolchainArgs() {
  try {
    const installed = execFileSync("rustup", ["target", "list", "--installed"], {
      cwd: repoRoot,
      env,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    if (installed.split(/\s+/).includes("wasm32-unknown-unknown")) {
      return [];
    }
    const toolchains = execFileSync("rustup", ["toolchain", "list"], {
      cwd: repoRoot,
      env,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    for (const rawLine of toolchains.split(/\r?\n/)) {
      const tc = rawLine.trim().split(/\s+/)[0];
      if (!tc) continue;
      try {
        const targets = execFileSync("rustup", [`+${tc}`, "target", "list", "--installed"], {
          cwd: repoRoot,
          env,
          encoding: "utf8",
          stdio: ["ignore", "pipe", "ignore"],
        });
        if (targets.split(/\s+/).includes("wasm32-unknown-unknown")) {
          return [`+${tc}`];
        }
      } catch {
        // continue
      }
    }
  } catch {
    // rustup unavailable; invoke cargo directly
  }
  return [];
}

const tcArgs = selectToolchainArgs();
execFileSync(
  "cargo",
  [
    ...tcArgs,
    "build",
    "--locked",
    "--release",
    "--target",
    "wasm32-unknown-unknown",
    "-p",
    "layerfs-cloudflare-wasm",
  ],
  {
    cwd: repoRoot,
    env,
    stdio: "inherit",
  },
);

const builtWasm = path.join(
  repoRoot,
  "target",
  "wasm32-unknown-unknown",
  "release",
  "layerfs_cloudflare_wasm.wasm",
);
if (!fs.existsSync(builtWasm)) {
  throw new Error(`expected WASM output missing at ${builtWasm}`);
}

const tmpDest = `${destWasm}.${process.pid}.tmp`;
fs.copyFileSync(builtWasm, tmpDest);
fs.renameSync(tmpDest, destWasm);
