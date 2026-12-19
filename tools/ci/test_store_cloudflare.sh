#!/usr/bin/env bash
# Local `wrangler dev` + Miniflare R2 automated integration test suite for the
# `cloudflare` Store backend (`layerfs-persistence --test cloudflare_e2e`).
#
# Starts `wrangler dev --local` in an isolated temporary persistence directory
# with `experimental_s3_credentials` enabled so Miniflare exposes its local R2
# S3-compatible endpoint at `http://127.0.0.1:<port>/cdn-cgi/local/r2/s3`.
#
# Usage
#   tools/ci/test_store_cloudflare.sh
#   tools/ci/test_store_cloudflare.sh --list
#   tools/ci/test_store_cloudflare.sh -- --nocapture
#
# Options
#   --list     Print the commands and environment without starting wrangler
#   --help     Show this help text
#   Arguments after `--` are appended to `cargo test`.
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"

usage() {
  sed -n '2,/^set -euo pipefail$/p' "${BASH_SOURCE[0]}" | sed '$d' | sed 's/^# \{0,1\}//'
}

refuse() {
  printf 'test_store_cloudflare: %s\n' "$1" >&2
  shift || true
  for line in "$@"; do printf '%s\n' "$line" >&2; done
  exit 2
}

list_only=0
passthrough=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --list) list_only=1 ;;
    -h|--help) usage; exit 0 ;;
    --) shift; passthrough=("$@"); break ;;
    *) refuse "unknown argument: $1 (try --help)" ;;
  esac
  shift
done

export CARGO_NET_GIT_FETCH_WITH_CLI=true
export GIT_SSL_NO_VERIFY=true
export NODE_OPTIONS="--dns-result-order=ipv4first${NODE_OPTIONS:+ $NODE_OPTIONS}"

if [ -z "${RUSTUP_HOME:-}" ] && [ -d /usr/local/rustup ] && [ -x /usr/local/cargo/bin/rustup ]; then
  export RUSTUP_HOME=/usr/local/rustup
fi

if ! command -v cargo >/dev/null 2>&1; then
  for candidate in "${HOME:-}/.cargo/bin" /usr/local/cargo/bin; do
    if [ -x "$candidate/cargo" ]; then
      PATH="$candidate:$PATH"
      export PATH
      break
    fi
  done
fi
if ! command -v cargo >/dev/null 2>&1 && [ "$list_only" -eq 0 ]; then
  refuse "cargo is not installed or not on PATH"
fi

cargo_cmd=(cargo)
if command -v rustup >/dev/null 2>&1 && rustup toolchain list 2>/dev/null | grep -q '^1\.85\.1'; then
  cargo_cmd=(cargo +1.85.1)
fi

worker_dir="$root/cloudflare/worker"
wrangler_bin="$worker_dir/node_modules/.bin/wrangler"
if [ "$list_only" -eq 0 ] && [ ! -x "$wrangler_bin" ]; then
  if command -v npx >/dev/null 2>&1; then
    wrangler_bin=""
  else
    refuse "wrangler not found at $wrangler_bin; run: npm --prefix cloudflare/worker ci"
  fi
fi

if [ "$list_only" -eq 0 ] && ! command -v python3 >/dev/null 2>&1; then
  refuse "python3 is required to allocate an ephemeral port and render temp wrangler config"
fi

token="${LAYERFS_TEST_CF_TOKEN:-layerfs-local-e2e-token}"
r2_bucket="${LAYERFS_TEST_CF_R2_BUCKET:-layerfs-packs}"
r2_access_key="${LAYERFS_TEST_CF_R2_ACCESS_KEY:-layerfs-local-ak}"
r2_secret_key="${LAYERFS_TEST_CF_R2_SECRET_KEY:-layerfs-local-sk}"

if [ "$list_only" -eq 1 ]; then
  printf '%s\n' \
    "Cloudflare Store local E2E harness" \
    "  repository: $root" \
    "  worker_dir: $worker_dir" \
    "  command:    ${cargo_cmd[*]} test --locked -p layerfs-persistence --test cloudflare_e2e${passthrough[*]:+ -- ${passthrough[*]}}"
  exit 0
fi

base_tmp="${LAYERFS_TEST_TMPDIR:-${TMPDIR:-/tmp}}"
mkdir -p -- "$base_tmp"
run_dir=$(mktemp -d "$base_tmp/layerfs-cf-e2e.XXXXXX")
wrangler_pid=""

cleanup() {
  local status=$?
  if [ -n "$wrangler_pid" ]; then
    kill "$wrangler_pid" 2>/dev/null || true
    # Terminate any child workerd process spawned under wrangler's process group if needed.
    pkill -P "$wrangler_pid" 2>/dev/null || true
    wait "$wrangler_pid" 2>/dev/null || true
  fi
  rm -rf -- "$run_dir"
  exit "$status"
}
trap cleanup EXIT INT TERM

port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')
cfg_path="$run_dir/wrangler.jsonc"
persist_dir="$run_dir/persist"
wrangler_log="$run_dir/wrangler.log"
mkdir -p -- "$persist_dir"

ln -s "$worker_dir/tsconfig.json" "$run_dir/tsconfig.json"
python3 - "$worker_dir/wrangler.jsonc" "$worker_dir/src/index.ts" "$run_dir" "$cfg_path" "$r2_bucket" "$r2_access_key" "$r2_secret_key" <<'PY'
import json, os, sys
src_cfg, src_main, run_dir, out_cfg, bucket, ak, sk = sys.argv[1:8]
with open(src_cfg, "r", encoding="utf-8") as f:
    cfg = json.load(f)
cfg["main"] = os.path.relpath(src_main, run_dir)
buckets = cfg.get("r2_buckets") or []
if not buckets:
    buckets = [{"binding": "PACKS_BUCKET", "bucket_name": bucket}]
buckets[0]["bucket_name"] = bucket
buckets[0]["local_dev"] = {
    "experimental_s3_credentials": {
        "accessKeyId": ak,
        "secretAccessKey": sk,
    }
}
cfg["r2_buckets"] = buckets
with open(out_cfg, "w", encoding="utf-8") as f:
    json.dump(cfg, f, indent=2)
PY

if [ -n "$wrangler_bin" ]; then
  wrangler_cmd=("$wrangler_bin")
else
  wrangler_cmd=(npx --prefix "$worker_dir" wrangler)
fi

node "$worker_dir/scripts/build-wasm.mjs"

(
  cd "$worker_dir"
  exec "${wrangler_cmd[@]}" dev \
    --local \
    --config "$cfg_path" \
    --ip 127.0.0.1 \
    --port "$port" \
    --persist-to "$persist_dir" \
    --var "LAYERFS_AUTH_TOKEN:$token" \
    --var "LAYERFS_GC_GRACE_MS:0"
) >"$wrangler_log" 2>&1 &
wrangler_pid=$!

if ! python3 - "$port" "$token" "$wrangler_pid" <<'PY'
import sys, time, urllib.request, urllib.error, os
port, token, pid = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
deadline = time.time() + 30.0
url = f"http://127.0.0.1:{port}/stores/readiness-probe/v1/health"
while time.time() < deadline:
    try:
        os.kill(pid, 0)
    except OSError:
        sys.exit(2)
    try:
        req = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
        with urllib.request.urlopen(req, timeout=1.0) as resp:
            if resp.status == 200:
                sys.exit(0)
    except Exception:
        time.sleep(0.25)
sys.exit(1)
PY
then
  printf 'test_store_cloudflare: wrangler dev failed to become ready on 127.0.0.1:%s\n' "$port" >&2
  cat "$wrangler_log" >&2 || true
  exit 1
fi

export LAYERFS_TEST_CF_WORKER_URL="http://127.0.0.1:${port}"
export LAYERFS_TEST_CF_TOKEN="$token"
export LAYERFS_TEST_CF_R2_ENDPOINT="http://127.0.0.1:${port}/cdn-cgi/local/r2/s3"
export LAYERFS_TEST_CF_R2_BUCKET="$r2_bucket"
export LAYERFS_TEST_CF_R2_ACCESS_KEY="$r2_access_key"
export LAYERFS_TEST_CF_R2_SECRET_KEY="$r2_secret_key"
export LAYERFS_TEST_CF_R2_REGION="auto"
export LAYERFS_TEST_CF_ALLOW_TLS="0"

cmd=("${cargo_cmd[@]}" test --locked -p layerfs-persistence --test cloudflare_e2e)
if [ "${#passthrough[@]}" -gt 0 ]; then
  cmd+=(-- "${passthrough[@]}")
fi

printf 'Running %s against wrangler dev at %s\n' "${cmd[*]}" "$LAYERFS_TEST_CF_WORKER_URL"
if ! "${cmd[@]}"; then
  printf '\n--- wrangler dev log (tail) ---\n' >&2
  tail -n 60 "$wrangler_log" >&2 || true
  exit 1
fi
