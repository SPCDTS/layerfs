# LayerFS Cloudflare Containers E2E Harness

End-to-end verification harness for running `layerfs` + `layerfs-daemon` inside Cloudflare Containers (`@cloudflare/sandbox@0.12.14`, `docker.io/cloudflare/sandbox:0.12.14`) backed by the `cloudflare` Store (`LayerfsStoreDO` + R2).

## Container Contract

1. **Multi-stage `linux/amd64` build (`Dockerfile`):**
   - Compiles `layerfs` (`layerfs-cli --features tls`) and `layerfs-daemon` on `ubuntu:22.04` (matching `docker.io/cloudflare/sandbox:0.12.14`'s `glibc 2.35` / `libssl3 3.0.2` ABI) with Rust `1.85.1`.
   - Installs `fuse3` (`fusermount3` setuid root) and creates non-root user `agent` (`uid=1000, gid=1000`).
2. **Root boot entrypoint (`entrypoint.sh`):**
   - Runs `chmod 0666 /dev/fuse` and prepares `/workspace/.layerfs` (`0700`, owned by `agent:agent`, on `ext4`) before `exec /container-server/sandbox "$@"`.
3. **Non-root `--host` (`KernelRoute::FuseUser`):**
   - Commands run as `agent` with `LAYERFS_ROOT=/workspace/.layerfs` and `LAYERFS_CALLER=agent`, mounting via `layerfs workspace mount <store>/<project> <branch> --host`.

## Local `colima` + `wrangler dev` Test

> **macOS `colima` memory note:** Compiling the Rust workspace under `qemu-x86_64` peaks around `~1.8 GiB` RSS in `rustc`; ensure `colima` has `>= 4 GiB` RAM or swap enabled.

1. Build the `linux/amd64` image in `colima` (without `docker-buildx`):

```sh
docker build --platform linux/amd64 \
  --build-arg LAYERFS_BUILD_COMMIT="$(git rev-parse HEAD)" \
  --build-arg LAYERFS_BUILD_DIRTY=false \
  --build-arg CARGO_BUILD_JOBS=1 \
  -f cloudflare/container-e2e/Dockerfile \
  -t layerfs-container-e2e:local .
```

2. Run the self-contained local E2E harness (automatically spawns an ephemeral `wrangler dev --local` from `cloudflare/worker` with Miniflare R2 `experimental_s3_credentials` unless `LAYERFS_E2E_STORE_URL` is already provided):

```sh
node cloudflare/container-e2e/test/e2e.mjs --mode local
```

## Live Cloudflare Deployment & E2E

Keep all secrets (`E2E_AUTH_TOKEN`, `LAYERFS_AUTH_TOKEN`, R2 S3 keys) out of repo files: use `wrangler secret put` and runtime environment variables.

> **macOS `colima` without `docker-buildx`:** `wrangler deploy` invokes `docker build --load --provenance=false`. When `docker-buildx` is absent, set `WRANGLER_DOCKER_BIN` to a wrapper script that strips `--load` and `--provenance=false` on `docker build` before forwarding to `docker`.

```sh
export NODE_OPTIONS=--dns-result-order=ipv4first
npm --prefix cloudflare/container-e2e run check
node cloudflare/container-e2e/test/e2e.mjs --mode live
```
