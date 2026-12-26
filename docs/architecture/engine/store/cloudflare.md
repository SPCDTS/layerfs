# Cloudflare Store

> **Status:** Current architecture guide for LayerFS 2.0.0; maintained with the source.

A Cloudflare Store stores its authoritative history, pack index, object locations, inode values, and GC leases in a per-Store **Cloudflare Durable Object** backed by SQLite (`cloudflare/worker/`), its immutable content packs in **Cloudflare R2**, and a local SQLite catalog replica + disk LRU pack cache under `<cache_dir>/cloudflare/<store_hash>/`.

| | |
| --- | --- |
| Layer | [Engine](../README.md) |
| Source | [`config/cloudflare.rs`](../../../../engine/crates/layerfs-persistence/src/config/cloudflare.rs), [`backend/cloudflare/`](../../../../engine/crates/layerfs-persistence/src/backend/cloudflare), [`layerfs-cloudflare-wasm`](../../../../engine/crates/layerfs-cloudflare-wasm), [`layerfs-store-service/src/store/open.rs`](../../../../engine/crates/layerfs-store-service/src/store/open.rs), [`layerfs-daemon/src/application/startup/`](../../../../engine/crates/layerfs-daemon/src/application/startup) |
| Worker | [`cloudflare/worker/`](../../../../cloudflare/worker) |

## Design

```text
CloudflareSelection --open--> CloudflareHandles
   |                              |
   +-- DoClient (HTTP/1.1+TLS) ---+---> Durable Object (/stores/<key>/v1/...)
   |     POST /v1/open, /v1/init  |       * transactional history + pack index
   |     (cold_inline_sync,       |       * monotonic change_log
   |      lease, reserve)         |       * .ndjson.gz + .lfsnap snapshots
   |     GET  /v1/sync            |       * mount leases + alarm-driven R2 GC
   |     GET/POST /v1/snapshot    |       * inline small-pack R2 upload (<= 2 MiB)
   |       (?format=bin|ndjson)   |
   |     POST /v1/lane/{hold,pass}|
   |     POST /v1/commit/fused    |
   |     POST /v1/commit/         |
   |       fused-inline           |
   |                              |
   +-- LocalCatalog (SQLite WAL) -+-> <cache>/cloudflare/<hash>/catalog.sqlite
   |     * exclusive MEMORY/OFF   |       * LFSNAP01 binary + NDJSON fallback
   |       staging -> atomic WAL  |       * /v1/sync & inline open sync
   |                              |
   +-- InFlightCoordinator -------+---> R2 Packs (<prefix>/packs/<pack_hex>)
   |     + PackAccessTracker      |       * singleflight + fg-priority gate
   |     + PackCache + Prefetch   |       * adaptive Range -> whole promotion
   |     + S3Client + ReadMetrics |       * SHA-256 + length auth before cache
```

## Read Coordination and Prefetch

`CloudflareSelection` exposes `read_policy: CloudflareReadPolicy` (`Coordinated` by
default, or `Legacy` rollback) and `enable_read_metrics: bool` (defaulting from
`LAYERFS_CLOUDFLARE_METRICS`) for per-mount `CloudflareReadMetrics` telemetry via
`CloudflareStorage::read_metrics()` and runtime toggles `set_read_metrics_enabled()`
/ `reset_read_metrics()`:

1. **In-flight singleflight (`InFlightCoordinator`):** [`coordination.rs`](../../../../engine/crates/layerfs-persistence/src/backend/cloudflare/coordination.rs) tracks up to `MAX_INFLIGHT_ENTRIES = 128` active whole-pack downloads keyed by `(digest, length)` (overflow bypasses safely without dropping safety). Waiters bound waits to `COALESCE_WAIT_TIMEOUT = 400 ms` and abort immediately via `signal_close` on unmount (`BackendUnavailable`). Small packs (`<= PACK_LIMIT`) hand off an `Arc<Vec<u8>>`; larger packs hand off `OnDisk` once `PackCache::put_pack` succeeds, or fall back cleanly via `CompletedNoCache` / `Failed`. Uncoordinated/bypassed overlaps are tracked separately as `concurrent_dup_fg_fg` and `concurrent_dup_fg_prefetch`.
2. **Foreground-priority prefetch:** [`prefetch.rs`](../../../../engine/crates/layerfs-persistence/src/backend/cloudflare/prefetch.rs) throttles background closure prefetch under `Coordinated` mode (`MAX_PREFETCH_PARALLEL_COORDINATED = 4`), yields (`BG_YIELD_AFTER_FG_NS = 40_000_000`, 40 ms) while foreground reads are active or recently ran, skips already-cached/in-flight/over-budget packs pre-flight, and streams origin bytes into `.part` files authenticated via SHA-256 + length before `.pack` rename. `bg_prefetch_requests` and `bg_prefetch_latency` count only actual R2 transfers (excluding budget/cache skips).
3. **Adaptive Range-to-whole promotion:** [`objects_read.rs`](../../../../engine/crates/layerfs-persistence/src/backend/cloudflare/objects_read.rs) keeps one-off sparse reads on `Range` GETs and uses bounded `PackAccessTracker` (`MAX_TRACKED_PACKS = 2048`) plus cache admission eligibility (`read.pack.length <= PACK_LIMIT && can_cache_len`) to promote only dense (`> 2` spans covering `>= 50%`), second-touch high-coverage (`>= 25%` cumulative), `>= 3`-touch, or actively in-flight `<= PACK_LIMIT` reads to whole-pack cache-backed fetches. `PackCache` evictions drain into `PackAccessTracker::invalidate` so post-eviction misses reset cleanly.
4. **Unified bounded telemetry (`CloudflareReadMetrics`, `PackCacheMetricsSnapshot`, `S3MetricsSnapshot`):** [`read_metrics.rs`](../../../../engine/crates/layerfs-persistence/src/backend/cloudflare/read_metrics.rs) and [`pack_attribution.rs`](../../../../engine/crates/layerfs-persistence/src/backend/cloudflare/pack_attribution.rs) export toggleable, privacy-safe diagnostics (`WINDOW_MODEL = "session_and_shared_pack_cache"`, `ASYNC_ATTRIBUTION = "background_prefetch_isolated_per_handle"`) without paths, pack IDs/digests, URLs, or credentials:
   - Per-op counters and bounded 96-bucket histograms (`AtomicLatencyHistogram`): `fg_whole_*`, `fg_range_*` (with `fg_range_to_whole_promotions`, `fg_fd_invalidation_fallbacks`), `fg_put_*`, `catalog_directory_hits/bytes`, `local_catalog_reads/latency`, `do_*` (attaching before `/v1/open` and `/v1/snapshot`), `bg_prefetch_*`, and `s3` HTTP transport reconciliation (`S3Metrics`).
   - Shared `PackCache` attribution (`cache: PackCacheMetricsSnapshot`, read once across writer + readers in `OpenedStore::cloudflare_metrics()`): bounded to `MAX_TRACKED_PACKS = 4096` with generation-tagged eviction pruning and `u128` 128-slice unique coverage masks attributing `prefetched_used_bytes` vs `prefetched_unused_bytes`, `prefetched_hit_bytes_served`, `puts_fg`, `puts_skipped`, `whole/range/handle` hits & misses, and `evictions`.
   - Foreground 24-bucket latency histogram (`fg_latency_buckets`, `fg_first_read_ns`) covering both direct cache hits and R2 fetches.

## Key Invariants

1. **Zero speculative retry on uncertain outcomes:** One HTTP/1.1 attempt per DO RPC and per R2 object operation; HTTP 5xx / truncated reply / timeout maps to `Uncertain` / `UnknownOutcome` (`attempt` idempotency keys guard `/v1/commit/fused`). Network drops during binary snapshot streaming (including post-footer EOF probes) fail in one attempt without silent fallback; only binary format/integrity/identity mismatch or `400`/`404`/`501` falls back once to canonical NDJSON.
2. **Local NVMe catalog & pack cache:** All read metadata queries (`locate`, `locate_chains`, `inode_values`, `signatures`, `branch`, `commit`) run locally against `catalog.sqlite` synchronized incrementally via `/v1/sync` (or cold-open `cold_inline_sync` / `/v1/snapshot?format=bin` `LFSNAP01` streaming). Cold rehydration writes a private staging DB (`journal_mode=MEMORY`, `synchronous=OFF`, `locking_mode=EXCLUSIVE`, `foreign_keys=OFF`) with deferred index/trigger creation, runs `PRAGMA foreign_key_check`, seals into Normal/WAL before atomic rename, and opens WAL/reader connections with `busy_timeout=0`.
3. **Kernel guard & ext4 placement:** `StoreService::open_cloudflare`, `open_cloudflare_read_only`, and daemon startup check `kernel_guard::check(&cache_dir.join("catalog.sqlite"))` so `catalog.sqlite` always resides on a private `0700` WAL-safe local filesystem (`ext4`/`xfs`/`btrfs` on Linux, `apfs`/`hfs` on macOS — never `tmpfs`).
4. **Scoped open options & reader derivation:** `CloudflareOpenOptions::metadata_only` (`open_cloudflare_metadata_write`) skips registering/heartbeating a GC mount lease and R2 prefetch for short-lived metadata mutations (`branch.fork`, `branch.remove`, `branch.publish`, `project.hide_path`), whereas `project.init` opens writable with `prefetch_max_packs = 0` while retaining a mount lease. `CloudflareHandles::open_read_only_from_open_json` (used by `store.connect`) and `CloudflareHandles::derive_read_only` (used by `StoreService::open_cloudflare`) reuse a verified `/v1/open` payload or open write session without a redundant `/v1/open` RPC.
5. **Atomic `fork_or_ensure`:** `/v1/history/op` `"fork"` accepts `ensure: true`; DO validates `source` (layer/commit/ancestry) and retired-branch constraints, returning `{ existing: true, snapshot }` without inserting a duplicate row (`ForkOutcome::Existing`) and syncing stale held catalogs when the remote branch advanced.
6. **Mount leases, inline pre-reservation & cold-start rehydration:** Writable `POST /v1/open` accepts optional `lease` (acquired inline in the same DO call; `LeaseProbe::check_now` reuses active leases within a 5 s freshness window) and optional `reserve: { packs, ordinals }` (default `{ packs: 4096, ordinals: 16384 }` matching `ReservationBlocks::default()`), returning `capabilities: { commit_fused_inline: true, inline_pack_max_bytes: 2097152 }`. Freshly opened handles that synced during `/v1/open` skip the immediate redundant `GET /v1/sync` on the first `branch_snapshot_named` call. `LeaseHandle` heartbeats `/v1/lease/heartbeat` while mounted and releases on `close()` / drop (`CloudflareStorage::drop`). A cold container with an empty `<cache_dir>` reconnects and rehydrates from `/v1/snapshot?format=bin` (`.lfsnap`, BLAKE3- and binding-verified) or `/v1/snapshot` (`.ndjson.gz`) + `/v1/sync` automatically.
7. **Inline small-pack fused commits (`POST /v1/commit/fused-inline`):** When the Worker advertises `capabilities.commit_fused_inline` and a fused commit carries `1..=32` packs totaling `<= inline_pack_max_bytes` (`2 MiB`), the client frames `[4B u32-be json_len][UTF-8 JSON body with inline_packs][pack_0 bytes]...` over the warm `DoClient` TLS socket. The DO validates frame bounds and hex digests strictly, uploads inline packs concurrently to `env.PACKS_BUCKET` with native R2 `sha256` verification before entering `transactionSync`, executes the standard `commit/fused` transaction (including optional `release_lane` and optional `reserve` refill `{ packs: 4096, ordinals: 16384 }`), and populates local `PackCache` on success. For larger commits or older Workers, the client selects the standard S3 PUT + `/v1/commit/fused` path before sending when total pack bytes exceed the limit or the capability is absent.
8. **Cloudflare Containers (`HostProcess` / `--host`):** Non-root `agent` user mounts via `KernelRoute::FuseUser` (`Mounting::User` -> setuid `fusermount3`) against `chmod 0666 /dev/fuse`.
9. **Single-source Rust WASM core (`layerfs-cloudflare-wasm`):** `cloudflare/worker/` compiles `engine/crates/layerfs-cloudflare-wasm` (`wasm32-unknown-unknown`, zero `unsafe` blocks, zero extra third-party crates) at build time so Durable Object history identity derivations, Commit/history-name checks, ancestor chain varint codecs, place-token ordering, and canonical/pooled object GC reference decoders execute the exact `layerfs-content` and `layerfs-history` Rust implementations.
10. **MVCC 2-phase streaming snapshots, auto-snapshot alarms, and byte-bounded `/v1/sync`:**
    - `pack`, `object_location`, and `inode_value_block` carry `published_seq` (idempotently added via `ALTER TABLE` on existing DOs) stamped to `change_log.seq` on insert.
    - `createSnapshot` runs **Phase 1** inside `transactionSync` (capturing `snapshotSeq` and small/mutable catalog/history tables within `MAX_SYNC_CAPTURE_BYTES = 2 MiB`; oversized Phase 1 streams seamlessly under gate), releases `snapshotMutationGate` immediately once Phase 1 finishes, then runs **Phase 2** in `2,048`-row pages filtered by `published_seq <= snapshotSeq` directly into `.ndjson.gz` and `.lfsnap` R2 multipart uploads so concurrent post-gate publishes never leak into either artifact (even with pre-reserved IDs) while GC waits for any in-flight snapshot.
    - `LayerfsStoreDO.alarm()` multiplexes GC and automatic snapshots (default `LAYERFS_AUTO_SNAPSHOT_INTERVAL = 256`, `0` disables), preserving the earliest scheduled wake time. Auto-compaction retains a `512`-entry trailing `change_log` window (`compactChangeLog(sql, Math.max(0, snapshotSeq - 512))`) so warm peers slightly behind delta-sync without `reset_required`. Explicit `POST /v1/snapshot { compact: true }` compacts through `snapshotSeq`.
    - `GET /v1/sync` (`readSyncPageRaw`) caps responses at `MAX_SYNC_PAGE_BYTES = 4 MiB` (always returning at least `1` entry) and splices raw UTF-8 `change_log.payload` bytes without `JSON.parse`/`JSON.stringify`.
11. **Durable Object `locationHint` co-location:** The Worker validates optional `X-Layerfs-Location-Hint` headers strictly against `wnam|enam|sam|weur|eeur|apac|oc|afr|me` (rejecting invalid values with `400 invalid_input`) or falls back to `LAYERFS_DEFAULT_LOCATION_HINT`, passing `{ locationHint }` into `env.STORE_DO.get(doId, { locationHint })`. `DoClient` and `CloudflareSelection` accept an optional `location_hint` (or `?location=<hint>` query parameter on `worker_url`, or `LAYERFS_CF_LOCATION_HINT`) and forward `X-Layerfs-Location-Hint` on DO requests.
