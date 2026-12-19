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

function hasWasmTarget(toolchainArgs = []) {
  try {
    const installed = execFileSync(
      "rustup",
      [...toolchainArgs, "target", "list", "--installed"],
      {
        cwd: repoRoot,
        env,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "ignore"],
      },
    );
    return installed.split(/\s+/).includes("wasm32-unknown-unknown");
  } catch {
    return false;
  }
}

function selectToolchainArgs() {
  if (hasWasmTarget(["+1.85.1"])) {
    return ["+1.85.1"];
  }
  if (hasWasmTarget()) {
    return [];
  }
  try {
    const toolchains = execFileSync("rustup", ["toolchain", "list"], {
      cwd: repoRoot,
      env,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    });
    const candidates = toolchains
      .split(/\r?\n/)
      .map((line) => line.trim().split(/\s+/)[0])
      .filter(Boolean)
      .sort((a, b) => Number(b.startsWith("1.85")) - Number(a.startsWith("1.85")));
    for (const tc of candidates) {
      if (hasWasmTarget([`+${tc}`])) {
        return [`+${tc}`];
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

const targetDir = process.env.CARGO_TARGET_DIR
  ? path.resolve(repoRoot, process.env.CARGO_TARGET_DIR)
  : path.join(repoRoot, "target");
const builtWasm = path.join(
  targetDir,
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
