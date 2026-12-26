//! A Cloudflare Store: explicit creation, open, discovery attach, and
//! handle composition over Durable Object catalog + R2 pack storage.
use crate::backend::{
    cloudflare::{
        acquisition::CloudflareAcquisition,
        client::{DoClient, DoError},
        codec::{hex_decode, hex_encode, JsonValue},
        coordination::InFlightCoordinator,
        fused_inline::{apply_reserved_reply, default_reserve_json, CloudflareCapabilities},
        history::CloudflareSession,
        lease::{build_heartbeat_body, LeaseHandle},
        local_catalog::{store_cache_dir, LocalCatalog, OpenMetadata},
        merge_scratch::CloudflareScratch,
        objects::CloudflareStorage,
        pack_cache::PackCache,
        prefetch::PrefetchHandle,
        read_metrics::{cloudflare_metrics_env, ReadMetricsRecorder},
    },
    Engine,
};
use crate::s3::{Credentials, Limits, S3Client, S3Config};
use crate::{HistoryProvider, SqlWork};
use layerfs_history::{CatalogId, HistoryCatalogConfig};
use layerfs_storage::{port::PersistenceError, StoragePolicy};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::Duration;

pub use crate::backend::cloudflare::acquisition::CloudflareAcquisition as Acquisition;
pub use crate::backend::cloudflare::history::CloudflareLaneHold;
pub use crate::backend::cloudflare::lease::CloudflareLeaseStatus;
pub use crate::backend::cloudflare::objects::CloudflareStorage as Storage;
pub use crate::backend::cloudflare::read_metrics::CloudflareReadMetrics;

/// Read & prefetch coordination strategy for [`CloudflareStorage`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum CloudflareReadPolicy {
    /// Coordinated in-flight coalescing, foreground-priority prefetch, and
    /// adaptive range-to-whole promotion based on short-term coverage, reuse, and cache budget.
    #[default]
    Coordinated,
    /// Legacy uncoordinated read and eager 16-way prefetch behavior.
    Legacy,
}

const DEFAULT_CACHE_MAX_BYTES: u64 = 1024 * 1024 * 1024;
const DEFAULT_PREFETCH_PACKS: usize = 64;
const DEFAULT_PART_SIZE: u64 = 16 * 1024 * 1024;

/// R2 / S3-compatible object storage parameters for a Cloudflare Store.
#[derive(Clone)]
pub struct CloudflareR2Config {
    /// S3 endpoint URL (`https://...` or `http://...`).
    pub endpoint: String,
    /// R2 bucket name.
    pub bucket: String,
    /// Optional slash-separated prefix within the bucket.
    pub prefix: String,
    /// SigV4 region (`"auto"` for Cloudflare R2).
    pub region: String,
    /// Access key ID.
    pub access_key: String,
    /// Secret access key (redacted in `Debug`).
    pub secret_key: String,
    /// Whether `https://` endpoints are permitted (default: `true`).
    pub allow_tls: bool,
    /// Whether an endpoint URL may include a base path (default: `true`).
    pub allow_endpoint_path: bool,
}

impl fmt::Debug for CloudflareR2Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudflareR2Config")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.bucket)
            .field("prefix", &self.prefix)
            .field("region", &self.region)
            .field("access_key", &self.access_key)
            .field("secret_key", &"<redacted>")
            .field("allow_tls", &self.allow_tls)
            .field("allow_endpoint_path", &self.allow_endpoint_path)
            .finish()
    }
}

/// Connection, authentication, and local cache settings for a Cloudflare Store.
#[derive(Clone)]
pub struct CloudflareSelection {
    /// Store Worker base URL (e.g. `https://layerfs-store.example.workers.dev`).
    pub worker_url: String,
    /// Store identifier routed to `/stores/<store_key>/v1/...`.
    pub store_key: String,
    /// Bearer token for authenticating to the Worker (redacted in `Debug`).
    pub worker_token: String,
    /// Direct R2 S3-compatible connection settings.
    pub r2: CloudflareR2Config,
    /// Root cache directory holding `cloudflare/<store_hash>/catalog.sqlite` and packs.
    pub cache_dir: PathBuf,
    /// Maximum local pack cache bytes (`min(configured, floor(avail * 0.25))`).
    pub pack_cache_max_bytes: u64,
    /// Maximum packs warmed in background closure prefetch on mount open.
    pub prefetch_max_packs: usize,
    /// Connect timeout for DO and R2 HTTP/1.1 connections.
    pub connect_timeout: Duration,
    /// Socket I/O timeout for DO and R2 HTTP/1.1 requests.
    pub io_timeout: Duration,
    /// Machine label recorded in DO mount leases.
    pub machine: String,
    /// Holder label recorded in DO mount leases.
    pub holder: String,
    /// Enables bounded, privacy-safe read/prefetch diagnostics on [`CloudflareStorage`].
    pub enable_read_metrics: bool,
    /// Read and prefetch coordination strategy.
    pub read_policy: CloudflareReadPolicy,
    /// Optional Cloudflare Durable Object `locationHint` (`wnam|enam|sam|weur|eeur|apac|oc|afr|me`).
    pub location_hint: Option<String>,
}

impl fmt::Debug for CloudflareSelection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CloudflareSelection")
            .field("worker_url", &self.worker_url)
            .field("store_key", &self.store_key)
            .field("worker_token", &"<redacted>")
            .field("r2", &self.r2)
            .field("cache_dir", &self.cache_dir)
            .field("pack_cache_max_bytes", &self.pack_cache_max_bytes)
            .field("prefetch_max_packs", &self.prefetch_max_packs)
            .field("connect_timeout", &self.connect_timeout)
            .field("io_timeout", &self.io_timeout)
            .field("machine", &self.machine)
            .field("holder", &self.holder)
            .field("enable_read_metrics", &self.enable_read_metrics)
            .field("read_policy", &self.read_policy)
            .field("location_hint", &self.location_hint)
            .finish()
    }
}

impl CloudflareSelection {
    /// Builds a selection with default timeouts, cache limits, and lease metadata.
    pub fn new(
        worker_url: impl Into<String>,
        store_key: impl Into<String>,
        worker_token: impl Into<String>,
        r2: CloudflareR2Config,
        cache_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            worker_url: worker_url.into(),
            store_key: store_key.into(),
            worker_token: worker_token.into(),
            r2,
            cache_dir: cache_dir.into(),
            pack_cache_max_bytes: DEFAULT_CACHE_MAX_BYTES,
            prefetch_max_packs: DEFAULT_PREFETCH_PACKS,
            connect_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(30),
            machine: "host".to_owned(),
            holder: format!("pid-{}", std::process::id()),
            enable_read_metrics: cloudflare_metrics_env(),
            read_policy: CloudflareReadPolicy::Coordinated,
            location_hint: std::env::var("LAYERFS_CF_LOCATION_HINT")
                .ok()
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty()),
        }
    }

    fn s3_config(&self) -> S3Config {
        S3Config {
            endpoint: self.r2.endpoint.clone(),
            bucket: self.r2.bucket.clone(),
            prefix: self.r2.prefix.trim_matches('/').to_owned(),
            region: self.r2.region.clone(),
            credentials: Credentials {
                access_key: self.r2.access_key.clone(),
                secret_key: self.r2.secret_key.clone(),
            },
            connect_timeout: self.connect_timeout,
            io_timeout: self.io_timeout,
            part_size: DEFAULT_PART_SIZE,
            limits: Limits {
                max_file: 16 * 1024 * 1024 * 1024,
                max_request: 16 * 1024 * 1024,
                piece_size: 16 * 1024 * 1024,
            },
            allow_endpoint_path: self.r2.allow_endpoint_path,
            max_kept: 64,
            allow_tls: self.r2.allow_tls,
        }
    }
}

/// Options controlling what background/lease resources a Cloudflare Store open acquires.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CloudflareOpenOptions {
    /// Whether to take and heartbeat a DO mount lease (`true` for daemons and pack writers).
    pub take_lease: bool,
    /// Maximum packs warmed in background closure prefetch (`0` disables prefetch).
    pub prefetch_packs: usize,
}

impl CloudflareOpenOptions {
    /// Options for a read-only or metadata-only session (no DO lease, no background prefetch).
    pub const fn metadata_only() -> Self {
        Self {
            take_lease: false,
            prefetch_packs: 0,
        }
    }
}

/// Physical, history, and acquisition handles over one Cloudflare Store.
pub struct CloudflareHandles {
    /// Bounded pack publication/read/allocation port backed by DO + R2 + local cache.
    pub storage: Arc<CloudflareStorage>,
    /// History authority synchronized with local `catalog.sqlite`.
    pub history: HistoryProvider,
    /// Init's acquisition working state backed by local SQLite scratch.
    pub acquisition: CloudflareAcquisition,
    session: Arc<CloudflareSession>,
}

impl CloudflareHandles {
    /// Initializes an uninitialized Cloudflare Store Durable Object via `POST /v1/init`,
    /// then opens it writable.
    pub fn create(
        selection: &CloudflareSelection,
        policy: StoragePolicy,
        history: &HistoryCatalogConfig,
    ) -> Result<Self, PersistenceError> {
        let policy = policy
            .validated()
            .map_err(|_| PersistenceError::Malformed)?;
        history.check().map_err(|_| PersistenceError::Malformed)?;
        let catalog_id =
            CatalogId::derive(&history.binding_key).map_err(|_| PersistenceError::Malformed)?;
        let client = Arc::new(
            DoClient::new_with_location_hint(
                &selection.worker_url,
                &selection.store_key,
                &selection.worker_token,
                selection.connect_timeout,
                selection.io_timeout,
                selection.location_hint.as_deref(),
            )
            .map_err(DoError::into_persistence)?,
        );

        let trace_salt = generate_trace_salt(&history.binding_key);
        let init_body = JsonValue::object([
            ("schema_version", JsonValue::Int(1)),
            ("r2_prefix", JsonValue::Str(selection.r2.prefix.clone())),
            (
                "binding_key",
                JsonValue::Str(hex_encode(&history.binding_key)),
            ),
            (
                "catalog_id",
                JsonValue::Str(hex_encode(&catalog_id.to_bytes())),
            ),
            (
                "store_policy",
                JsonValue::object([
                    ("format_profile", JsonValue::Int(1)),
                    (
                        "small_file_threshold_bytes",
                        JsonValue::Int(policy.small_file_threshold_bytes() as i64),
                    ),
                    (
                        "whole_file_delta_max_depth",
                        JsonValue::Int(i64::from(policy.whole_file_delta_max_depth())),
                    ),
                    (
                        "chunk_delta_max_depth",
                        JsonValue::Int(i64::from(policy.chunk_delta_max_depth())),
                    ),
                    (
                        "metadata_delta_max_depth",
                        JsonValue::Int(i64::from(policy.metadata_delta_max_depth())),
                    ),
                    ("trace_salt", JsonValue::Str(hex_encode(&trace_salt))),
                ]),
            ),
        ]);
        client
            .post_checked("/v1/init", &init_body)
            .map_err(DoError::into_persistence)?;
        Self::open_internal(
            selection,
            Some(&history.binding_key),
            history.cursor_key,
            true,
            CloudflareOpenOptions {
                take_lease: true,
                prefetch_packs: selection.prefetch_max_packs,
            },
            Some(client),
            None,
        )
    }

    /// Opens validated authority for reads and writes.
    pub fn open_writable(
        selection: &CloudflareSelection,
        binding: &[u8],
        cursor_key: [u8; 32],
    ) -> Result<Self, PersistenceError> {
        Self::open_writable_with_options(
            selection,
            binding,
            cursor_key,
            CloudflareOpenOptions {
                take_lease: true,
                prefetch_packs: selection.prefetch_max_packs,
            },
        )
    }

    /// Opens validated authority for writes with explicit lease and prefetch options.
    pub fn open_writable_with_options(
        selection: &CloudflareSelection,
        binding: &[u8],
        cursor_key: [u8; 32],
        options: CloudflareOpenOptions,
    ) -> Result<Self, PersistenceError> {
        Self::open_internal(
            selection,
            Some(binding),
            cursor_key,
            true,
            options,
            None,
            None,
        )
    }

    /// Opens one read-only session with binding validation.
    pub fn open_read_only(
        selection: &CloudflareSelection,
        binding: &[u8],
        cursor_key: [u8; 32],
    ) -> Result<Self, PersistenceError> {
        Self::open_internal(
            selection,
            Some(binding),
            cursor_key,
            false,
            CloudflareOpenOptions {
                take_lease: false,
                prefetch_packs: selection.prefetch_max_packs,
            },
            None,
            None,
        )
    }

    /// Opens one read-only session reusing an already-fetched `POST /v1/open` JSON body
    /// (for example from a preceding `store connect` probe) without issuing a second `/v1/open`.
    pub fn open_read_only_from_open_json(
        selection: &CloudflareSelection,
        binding: &[u8],
        cursor_key: [u8; 32],
        open_reply_json: &str,
    ) -> Result<Self, PersistenceError> {
        let open_reply =
            JsonValue::parse(open_reply_json).map_err(|_| PersistenceError::Malformed)?;
        Self::open_internal(
            selection,
            Some(binding),
            cursor_key,
            false,
            CloudflareOpenOptions::metadata_only(),
            None,
            Some(open_reply),
        )
    }

    /// Derives a read-only handle sharing this session's `DoClient`, `LocalCatalog`,
    /// `PackCache`, and `S3Client` without issuing another `/v1/open` request or holding a lease.
    pub fn derive_read_only(&self) -> Result<Self, PersistenceError> {
        self.session
            .check_open()
            .map_err(|_| PersistenceError::Refused {
                status: "cloudflare session closed".to_owned(),
            })?;
        let storage = Arc::new(self.storage.derive_read_only());
        let session = Arc::new(CloudflareSession::new(
            Arc::clone(&storage),
            false,
            self.history.catalog_id.to_bytes(),
            self.session.incarnation,
        ));
        let history = HistoryProvider {
            engine: Engine::Cloudflare(Arc::clone(&session)),
            sqlite_writer: None,
            catalog_id: self.history.catalog_id,
            incarnation: self.history.incarnation,
            cursor_key: self.history.cursor_key,
            digest_floor: self.history.digest_floor,
            trace_salt: self.history.trace_salt,
            mark_budget: AtomicU64::new(crate::history::spill::BUDGET_BYTES),
        };
        let acquisition = CloudflareAcquisition::new(
            self.storage.catalog.store_dir().to_path_buf(),
            self.storage.binding.clone(),
            self.history.cursor_key,
            false,
        );
        Ok(Self {
            storage,
            history,
            acquisition,
            session,
        })
    }

    /// Reads the locally cached Cloudflare catalog identity `(applied_seq, catalog_id, incarnation, r2_prefix)`
    /// if a `catalog.sqlite` already exists under `cache_dir`.
    pub fn cached_catalog_state(
        cache_dir: &std::path::Path,
        store_key: &str,
    ) -> Option<(u64, [u8; 32], i64, String)> {
        LocalCatalog::probe_catalog_state(cache_dir, store_key)
    }

    /// Returns the local cache subdirectory for `store_key` (`<cache_dir>/cloudflare/<store_hash>`).
    pub fn store_cache_dir(cache_dir: &std::path::Path, store_key: &str) -> PathBuf {
        store_cache_dir(cache_dir, store_key)
    }

    /// Side-effect-free read-only check verifying `catalog.sqlite` exists in WAL
    /// mode and already contains non-retired rows for `project` and `branch`.
    pub fn local_catalog_has_branch(
        cache_dir: &std::path::Path,
        store_key: &str,
        project: &str,
        branch: &str,
    ) -> bool {
        LocalCatalog::probe_has_branch(cache_dir, store_key, project, branch)
    }

    /// Discovers the Store's `binding_key` via `POST /v1/open { discover: true }`
    /// and opens one read-only session.
    pub fn attach_read_only(
        selection: &CloudflareSelection,
        cursor_key: [u8; 32],
    ) -> Result<Self, PersistenceError> {
        Self::open_internal(
            selection,
            None,
            cursor_key,
            false,
            CloudflareOpenOptions::metadata_only(),
            None,
            None,
        )
    }

    /// Discovers and returns the Store's `binding_key` via `POST /v1/open { discover: true }`.
    pub fn binding(selection: &CloudflareSelection) -> Result<Vec<u8>, PersistenceError> {
        let client = Arc::new(
            DoClient::new_with_location_hint(
                &selection.worker_url,
                &selection.store_key,
                &selection.worker_token,
                selection.connect_timeout,
                selection.io_timeout,
                selection.location_hint.as_deref(),
            )
            .map_err(DoError::into_persistence)?,
        );
        let reply = client
            .post_checked(
                "/v1/open",
                &JsonValue::object([
                    ("discover", JsonValue::Bool(true)),
                    ("schema_version", JsonValue::Int(1)),
                ]),
            )
            .map_err(DoError::into_persistence)?;
        let hex = reply
            .get_str("binding_key")
            .ok_or(PersistenceError::Malformed)?;
        hex_decode(hex).ok_or(PersistenceError::Malformed)
    }

    fn open_internal(
        selection: &CloudflareSelection,
        binding: Option<&[u8]>,
        cursor_key: [u8; 32],
        writable: bool,
        options: CloudflareOpenOptions,
        existing_client: Option<Arc<DoClient>>,
        prefetched_open_reply: Option<JsonValue>,
    ) -> Result<Self, PersistenceError> {
        let is_fresh_create = existing_client.is_some();
        let client = match existing_client {
            Some(c) => c,
            None => Arc::new(
                DoClient::new_with_location_hint(
                    &selection.worker_url,
                    &selection.store_key,
                    &selection.worker_token,
                    selection.connect_timeout,
                    selection.io_timeout,
                    selection.location_hint.as_deref(),
                )
                .map_err(DoError::into_persistence)?,
            ),
        };
        let metrics = Arc::new(ReadMetricsRecorder::new(selection.enable_read_metrics));
        client.attach_metrics(Arc::clone(&metrics));
        let r2 = Arc::new(
            S3Client::new(selection.s3_config())
                .map_err(crate::backend::cloudflare::objects::s3_to_persistence)?,
        );
        r2.set_metrics_enabled(selection.enable_read_metrics);
        let expected_cid = binding
            .and_then(|b| CatalogId::derive(b).ok())
            .map(|cid| cid.to_bytes());
        let used_live_open = prefetched_open_reply.is_none();
        let inline_lease_id =
            (used_live_open && writable && options.take_lease).then(LeaseHandle::next_lease_id);
        let open_reply = match prefetched_open_reply {
            Some(reply) => reply,
            None => {
                let since_seq = if is_fresh_create {
                    None
                } else {
                    LocalCatalog::probe_since_seq(
                        &selection.cache_dir,
                        &selection.store_key,
                        &selection.r2.prefix,
                        expected_cid,
                    )
                };
                let mut open_fields = vec![
                    ("schema_version", JsonValue::Int(1)),
                    ("r2_prefix", JsonValue::Str(selection.r2.prefix.clone())),
                ];
                if let Some(b) = binding {
                    open_fields.push(("binding_key", JsonValue::Str(hex_encode(b))));
                } else {
                    open_fields.push(("discover", JsonValue::Bool(true)));
                }
                if let Some(seq) = since_seq {
                    open_fields.push(("since_seq", JsonValue::Int(seq as i64)));
                    open_fields.push(("sync_limit", JsonValue::Int(256)));
                } else {
                    open_fields.push(("cold_inline_sync", JsonValue::Bool(true)));
                    open_fields.push(("sync_limit", JsonValue::Int(256)));
                }
                if let Some(ref lease_id) = inline_lease_id {
                    open_fields.push((
                        "lease",
                        build_heartbeat_body(lease_id, &selection.machine, &selection.holder, &[]),
                    ));
                    open_fields.push(("reserve", default_reserve_json()));
                }
                client
                    .post_checked("/v1/open", &JsonValue::object(open_fields))
                    .map_err(DoError::into_persistence)?
            }
        };
        let mut inline_lease_guard = InlineLeaseGuard {
            client: Arc::clone(&client),
            lease_id: if open_reply.get("lease").is_some() {
                inline_lease_id.clone()
            } else {
                None
            },
        };
        let capabilities = CloudflareCapabilities::from_open_json(&open_reply);
        let mut meta = OpenMetadata::from_open_json(&open_reply)?;
        if meta.r2_prefix.trim_matches('/') != selection.r2.prefix.trim_matches('/') {
            return Err(PersistenceError::Refused {
                status: "r2_prefix mismatch".to_owned(),
            });
        }
        let resolved_binding = match (binding, meta.binding_key.as_ref()) {
            (Some(expected), Some(got)) if expected != got.as_slice() => {
                return Err(PersistenceError::Refused {
                    status: "binding_key mismatch".to_owned(),
                });
            }
            (Some(expected), _) => expected.to_vec(),
            (None, Some(got)) => got.clone(),
            (None, None) => return Err(PersistenceError::Malformed),
        };
        let derived_cid =
            CatalogId::derive(&resolved_binding).map_err(|_| PersistenceError::Malformed)?;
        if derived_cid.to_bytes() != meta.catalog_id {
            return Err(PersistenceError::Malformed);
        }
        meta.binding_digest = Some(
            crate::backend::cloudflare::snapshot_bin::compute_snapshot_binding_digest(
                &resolved_binding,
            ),
        );

        let catalog = Arc::new(LocalCatalog::open_or_rehydrate(
            &selection.cache_dir,
            &client,
            &meta,
        )?);
        let cache = Arc::new(PackCache::open_with_metrics(
            catalog.store_dir(),
            selection.pack_cache_max_bytes,
            selection.enable_read_metrics,
        )?);
        let scratch = Arc::new(CloudflareScratch::new(catalog.store_dir()));

        let policy_json = open_reply
            .get("store_policy")
            .ok_or(PersistenceError::Malformed)?;
        let digest_floor = policy_json
            .get_u64("small_file_threshold_bytes")
            .unwrap_or(131_072);
        let trace_salt_hex = policy_json
            .get_str("trace_salt")
            .ok_or(PersistenceError::Malformed)?;
        let trace_salt_bytes = hex_decode(trace_salt_hex).ok_or(PersistenceError::Malformed)?;
        let trace_salt: [u8; 32] = trace_salt_bytes
            .try_into()
            .map_err(|_| PersistenceError::Malformed)?;

        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let coordinator = Arc::new(InFlightCoordinator::new(
            Arc::clone(&closed),
            Arc::clone(&metrics),
        ));
        let lease = (writable && options.take_lease).then(|| {
            let lease_id = inline_lease_guard
                .disarm()
                .or(inline_lease_id)
                .unwrap_or_else(LeaseHandle::next_lease_id);
            let initial = open_reply.get("lease").cloned().map(Ok);
            LeaseHandle::start_with_initial(
                Arc::clone(&client),
                lease_id,
                selection.machine.clone(),
                selection.holder.clone(),
                initial,
            )
        });
        let prefetch = if options.prefetch_packs > 0 {
            Some(PrefetchHandle::start(
                Arc::clone(&catalog),
                Arc::clone(&cache),
                Arc::clone(&r2),
                options.prefetch_packs,
                Arc::clone(&metrics),
                Arc::clone(&coordinator),
                selection.read_policy,
            ))
        } else {
            None
        };

        let storage = Arc::new(CloudflareStorage::new(
            client,
            catalog.clone(),
            cache,
            r2,
            scratch,
            meta.incarnation,
            resolved_binding.clone(),
            lease,
            prefetch,
            metrics,
            coordinator,
            closed,
            selection.read_policy,
            capabilities,
        ));
        apply_reserved_reply(&storage, &open_reply);
        let session = Arc::new(CloudflareSession::new(
            Arc::clone(&storage),
            writable,
            meta.catalog_id,
            meta.incarnation,
        ));
        session.set_fresh_sync(used_live_open);
        let history = HistoryProvider {
            engine: Engine::Cloudflare(Arc::clone(&session)),
            sqlite_writer: None,
            catalog_id: derived_cid,
            incarnation: meta.incarnation as u64,
            cursor_key,
            digest_floor,
            trace_salt,
            mark_budget: AtomicU64::new(crate::history::spill::BUDGET_BYTES),
        };
        let acquisition = CloudflareAcquisition::new(
            store_cache_dir(&selection.cache_dir, &selection.store_key),
            resolved_binding,
            cursor_key,
            writable,
        );
        Ok(Self {
            storage,
            history,
            acquisition,
            session,
        })
    }

    /// Cancels background prefetch, releases DO mount lease, and marks session closed.
    pub fn close(&self) {
        self.session.close();
    }

    /// Returns diagnostic counters for this Cloudflare Store session.
    pub fn diagnostics(&self) -> Result<SqlWork, PersistenceError> {
        self.storage.diagnostics()
    }
}

struct InlineLeaseGuard {
    client: Arc<DoClient>,
    lease_id: Option<String>,
}

impl InlineLeaseGuard {
    fn disarm(&mut self) -> Option<String> {
        self.lease_id.take()
    }
}

impl Drop for InlineLeaseGuard {
    fn drop(&mut self) {
        if let Some(lease_id) = self.lease_id.take() {
            let body = JsonValue::object([
                ("lease_id", JsonValue::Str(lease_id)),
                ("release", JsonValue::Bool(true)),
            ]);
            let _ = self.client.post_checked("/v1/lease/heartbeat", &body);
        }
    }
}

fn generate_trace_salt(binding_key: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut buf = [0u8; 32];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(&mut buf).is_ok() {
            return buf;
        }
    }
    let mut h = Sha256::new();
    h.update(b"layerfs-trace-salt");
    h.update(binding_key);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    h.update(now.to_le_bytes());
    h.finalize().into()
}
