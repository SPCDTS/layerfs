# Cloudflare Store

> **Status:** Current architecture guide for LayerFS 2.0.0; maintained with the source.

A Cloudflare Store stores its authoritative history, pack index, object locations, inode values, and GC leases in a per-Store **Cloudflare Durable Object** backed by SQLite (`cloudflare/worker/`), its immutable content packs in **Cloudflare R2**, and a local SQLite catalog replica + disk LRU pack cache under `<cache_dir>/cloudflare/<store_hash>/`.

| | |
| --- | --- |
| Layer | [Engine](../README.md) |
| Source | [`config/cloudflare.rs`](../../../../engine/crates/layerfs-persistence/src/config/cloudflare.rs), [`backend/cloudflare/`](../../../../engine/crates/layerfs-persistence/src/backend/cloudflare), [`layerfs-store-service/src/store/open.rs`](../../../../engine/crates/layerfs-store-service/src/store/open.rs), [`layerfs-daemon/src/application/startup/`](../../../../engine/crates/layerfs-daemon/src/application/startup) |
| Worker | [`cloudflare/worker/`](../../../../cloudflare/worker) |

## Design

```text
CloudflareSelection --open--> CloudflareHandles
   |                              |
   +-- DoClient (HTTP/1.1+TLS) ---+---> Durable Object (/stores/<key>/v1/...)
   |     POST /v1/open, /v1/init  |       * transactional history + pack index
   |     GET  /v1/sync            |       * monotonic change_log & gzip snapshots
   |     GET/POST /v1/snapshot    |       * mount leases + alarm-driven R2 GC
   |     POST /v1/lane/{hold,pass}|
   |     POST /v1/commit/fused    |
   |                              |
   +-- LocalCatalog (SQLite WAL) -+---> <cache_dir>/cloudflare/<store_hash>/catalog.sqlite
   |                              |       * incremental /v1/sync & /v1/snapshot rehydration
   |                              |
   +-- PackCache + S3Client ------+---> R2 Pack Bucket (<r2_prefix>/packs/<pack_hex>)
         * ranged & whole GET     |       * dynamic disk budget (min(cfg, floor(avail*0.25)))
         * parallel R2 PUT        |       * atomic .part -> .pack rename
```

## Key Invariants

1. **Zero speculative retry on uncertain outcomes:** One HTTP/1.1 attempt per DO RPC and per R2 object operation; HTTP 5xx / truncated reply / timeout maps to `Uncertain` / `UnknownOutcome` (`attempt` idempotency keys guard `/v1/commit/fused`).
2. **Local NVMe catalog & pack cache:** All read metadata queries (`locate`, `locate_chains`, `inode_values`, `signatures`, `branch`, `commit`) run locally against `catalog.sqlite` synchronized incrementally via `/v1/sync` (or full `/v1/snapshot` on cold start / compacted lag).
3. **Kernel guard & ext4 placement:** `StoreService::open_cloudflare`, `open_cloudflare_read_only`, and daemon startup check `kernel_guard::check(&cache_dir.join("catalog.sqlite"))` so `catalog.sqlite` always resides on a private `0700` WAL-safe local filesystem (`ext4`/`xfs`/`btrfs` on Linux, `apfs`/`hfs` on macOS — never `tmpfs`).
4. **Scoped open options & reader derivation:** `CloudflareOpenOptions::metadata_only` (`open_cloudflare_metadata_write`) skips registering/heartbeating a GC mount lease for short-lived metadata writes (`branch fork`, `project init`), while `CloudflareHandles::open_read_only_from_open_json` and `CloudflareHandles::derive_read_only` allow reuse of a verified `/v1/open` payload or open write session without a redundant `/v1/open` RPC.
5. **Atomic `fork_or_ensure`:** `/v1/history/op` `"fork"` accepts `ensure: true`; DO validates `source` (layer/commit/ancestry) and retired-branch constraints, returning `{ existing: true, snapshot }` without inserting a duplicate row (`ForkOutcome::Existing`) and syncing stale held catalogs when the remote branch advanced.
6. **Mount leases & cold-start rehydration:** `LeaseHandle` heartbeats `/v1/lease/heartbeat` while mounted and releases on `close()` / drop (`CloudflareStorage::drop`). A cold container with an empty `<cache_dir>` reconnects and rehydrates from `/v1/snapshot` + `/v1/sync` automatically.
7. **Cloudflare Containers (`HostProcess` / `--host`):** Non-root `agent` user mounts via `KernelRoute::FuseUser` (`Mounting::User` -> setuid `fusermount3`) against `chmod 0666 /dev/fuse`.
