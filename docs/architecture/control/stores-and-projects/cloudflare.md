# Cloudflare Stores

> **Status:** Current architecture guide for LayerFS 2.0.0; maintained with the source.

A Cloudflare Store registers a remote Cloudflare Durable Object Worker + R2 pack bucket in `home` (`store/<name>/record.json`) with credentials kept solely in `secret/login/<store>.json` (`0600` in `0700` directory).

| | |
| --- | --- |
| Layer | [Control](../README.md) |
| Source | [`backend/cloudflare/`](../../../../control/crates/layerfs-store/src/backend/cloudflare), [`admin/`](../../../../control/crates/layerfs-store/src/admin), [`layerfs-sandbox/src/`](../../../../control/crates/layerfs-sandbox/src), [`layerfs-inspect/src/`](../../../../control/crates/layerfs-inspect/src) |
| Engine | [Engine: Cloudflare Store](../../engine/store/cloudflare.md) |

## URL and Credential Hygiene

- `store.connect <store> <url> [--user <r2_access_key_id>] [--password-stdin] [--dry-run]` routes URLs starting with `cloudflare+https://` or `cloudflare+http://` to [`backend/cloudflare/`](../../../../control/crates/layerfs-store/src/backend/cloudflare).
- Format: `cloudflare+https://<worker-host>[:port][/stores/<key>]?r2=<s3-endpoint>&bucket=<bucket>[&prefix=<prefix>][&region=<region>][&store=<key>]` (or `cloudflare+http://...` for local Wrangler/Miniflare).
- [`address.rs::holds_login`](../../../../control/crates/layerfs-store/src/backend/cloudflare/address.rs) refuses any URL with userinfo (`@`), `#`, or credential query parameters (`token=`, `auth=`, `secret=`, `password=`, `access_key=`, `secret_key=`, `session_token=`, etc.) before persisting or logging; `store.get` renders [`HIDDEN`](../../../../control/crates/layerfs-store/src/backend/cloudflare/address.rs) (`"cloudflare://<hidden: not an address alone>"`) if one is ever present.
- Passing `--synchronous_commit` on a `cloudflare+http(s)://` URL is refused `InvalidInput`.
- `--user` passes `<r2_access_key_id>`; `--password-stdin` accepts either JSON `{"worker_token":"...","r2_secret_key":"..."}` or two newline-separated lines `<worker_token>\n<r2_secret_key>`. Both secrets are wiped on drop via `layerfs_home::secret::wipe` and redacted in `Debug`.

## Connect, Attach, and Cache Placement

- **Auto-`/v1/init` & `dry_run`:** `store.connect` probes `/v1/health`, R2 `ListObjectsV2(max-keys=1)`, and `/v1/open { discover: true }`. If the DO returns `404` (`uninitialized`), `store.connect` initializes it via `/v1/init` (unless `--dry-run`, which sets `here.empty = true` without mutating the DO or `home`). Existing projects are imported into `home`, and `unclaimed_by_others` refuses `Exists` if another Store in `home` already holds the same `binding`.
- **Execution & Sandbox Support:** `StoreRef::Cloudflare` runs Store calls in-process (`Executor::Local`) and supports Sandboxes on `macos-host`, `linux-host`, `docker`, `apple-container`, and `lima` (checked via `sandbox_allowed(..., StoreKind::Cloudflare)` and `store.attach`).
- **Cache Directory:** Local catalog and pack cache root resolves from `LAYERFS_CLOUDFLARE_CACHE_DIR`, else `<layerfs_home_root>/cache/cloudflare` (e.g. `/workspace/.layerfs/cache/cloudflare` on `ext4` in Cloudflare Containers).
- **Disconnect:** `store.disconnect` removes local Store/project records and `secret/login/<store>.json`; DO and R2 data remain intact.
