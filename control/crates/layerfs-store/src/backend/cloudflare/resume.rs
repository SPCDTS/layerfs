//! Single-call Cloudflare Store verification, credential update, and optional
//! creation for `workspace.resume`.
use super::address::{self, ParsedAddress};
use super::connect::{init_do, unclaimed_by_others};
use super::{check, login, open};
use crate::admin::record::identity::{Identity, Kind};
use crate::admin::record::store::{StoreKind, StoreRecord, StoreRef};
use layerfs_home::disk::{self, paths};
use layerfs_home::names::StoreName;
use layerfs_home::reply::outcome::refused;
use layerfs_protocol::sdk::{SdkRefusal, SdkValue};
use std::path::Path;
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, SdkRefusal>;

/// Outcome of probing and locally registering a Cloudflare Store for resume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreResumeOutcome {
    /// Store already existed remotely; local record and credentials are ready.
    Existing {
        /// Confirmed remote Store binding key.
        binding: Vec<u8>,
        /// Worker server version banner reported by `/v1/open` health probe.
        server_version: String,
        /// Whether credentials or endpoint URL differed from the previously saved local record.
        creds_changed: bool,
        /// Full `/v1/open` JSON payload captured during discovery probe, when available.
        open_reply_json: Option<String>,
    },
    /// Store was confirmed missing remotely and initialized because `allow_create` was true.
    Created {
        /// Newly initialized Store binding key.
        binding: Vec<u8>,
        /// Worker server version banner reported by `/v1/open` health probe.
        server_version: String,
    },
    /// Store was confirmed missing remotely and `allow_create` was false.
    Missing {
        /// Worker server version banner reported by `/v1/open` health probe.
        server_version: String,
    },
}

/// Parameters for [`ensure_store`].
pub struct ResumeStoreParams<'a> {
    /// Local Store name.
    pub store: &'a StoreName,
    /// Worker + R2 Cloudflare Store URL.
    pub url: &'a str,
    /// R2 access key ID (`user`).
    pub user: &'a str,
    /// Short-lived Worker bearer token.
    pub worker_token: &'a str,
    /// Short-lived R2 secret access key.
    pub r2_secret_key: &'a str,
    /// Optional machine name to attach locally (`linux-host` / `macos-host`).
    pub attach_machine: Option<&'a str>,
    /// Whether initializing a missing remote DO Store is explicitly permitted.
    pub allow_create: bool,
    /// Whether updated credentials or endpoint URL may overwrite the saved local Store login.
    /// Set to `false` when inspecting an already-mounted workspace whose live daemon still holds
    /// prior credentials in memory.
    pub allow_cred_update: bool,
    /// Overall deadline bounding network probes.
    pub deadline: Instant,
}

/// Validates credentials & compatibility against the remote Cloudflare Worker + R2,
/// confirms Store identity, and registers or updates the local `StoreRecord` + secrets
/// without running redundant listing or machine-attach probes.
pub fn ensure_store(home: &Path, params: &ResumeStoreParams<'_>) -> Result<StoreResumeOutcome> {
    let name = params.store.as_str();
    address::refuse_login(params.url)?;
    let parsed = address::parse(params.url, name)?;
    validate_non_empty(params.user, "user")?;
    validate_non_empty(params.worker_token, "worker_token")?;
    validate_non_empty(params.r2_secret_key, "r2_secret_key")?;

    // Check existing local record early for non-Cloudflare or conflicting identity before remote I/O
    // if local state already disagrees with the requested Store configuration.
    if let Some(existing) = StoreRecord::read(home, name)? {
        validate_local_compatibility(&existing, name, &parsed)?;
    }

    let rem = params.deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(refused("Timeout", "Cloudflare Store probe timed out"));
    }
    let cache = open::cache_dir(Some(home))?;
    let mut probe = open::selection_from_parts(
        &parsed,
        params.user,
        params.worker_token,
        params.r2_secret_key,
        cache,
        Duration::from_secs(10).min(rem),
    );
    probe.connect_timeout = probe.connect_timeout.min(rem);
    probe.io_timeout = probe.io_timeout.min(rem);

    let (reached, discovered) = check::first_with_open_before(&probe, params.deadline)?;
    let server_version = reached
        .get_text("server_version")
        .unwrap_or("cloudflare/1")
        .to_owned();
    let reach = crate::admin::status::observed::Reach::of(&Ok(reached));

    match discovered {
        None => {
            if !params.allow_create {
                return Ok(StoreResumeOutcome::Missing { server_version });
            }
            if let Some(existing) = StoreRecord::read(home, name)? {
                return Err(refused(
                    "Conflict",
                    format!(
                        "Store {name} already has a local record ({}) while remote DO is uninitialized",
                        existing.name()
                    ),
                ));
            }
            let fresh = Identity {
                kind: Kind::Cloudflare,
                binding: layerfs_home::record::token::random()?.to_vec(),
                cursor_key: layerfs_home::record::token::random()?,
            };
            let (binding, created_here) = init_do(&probe, &fresh)?;
            let cursor = fresh.cursor_key.to_vec();
            let creds_changed = save_or_update_locked(
                home,
                params,
                &parsed,
                &binding,
                Some(&cursor),
                params.allow_cred_update,
            )?;
            crate::admin::status::observed::record(home, name, None, &reach);
            if let Some(machine) = params.attach_machine {
                crate::admin::status::observed::record(home, name, Some(machine), &reach);
            }
            if created_here.is_some() {
                Ok(StoreResumeOutcome::Created {
                    binding,
                    server_version,
                })
            } else {
                Ok(StoreResumeOutcome::Existing {
                    binding,
                    server_version,
                    creds_changed,
                    open_reply_json: None,
                })
            }
        }
        Some(discovered) => {
            let binding = discovered.binding;
            let open_reply_json = discovered.open_reply_json;
            let creds_changed = save_or_update_locked(
                home,
                params,
                &parsed,
                &binding,
                None,
                params.allow_cred_update,
            )?;
            if !creds_changed || params.allow_cred_update {
                if let Ok(record) = StoreRecord::of(home, name) {
                    super::probe_cache::store(
                        &record,
                        &probe,
                        &binding,
                        &discovered.catalog,
                        &discovered.server_version,
                        discovered.latency_ms,
                    );
                }
            }
            crate::admin::status::observed::record(home, name, None, &reach);
            if let Some(machine) = params.attach_machine {
                crate::admin::status::observed::record(home, name, Some(machine), &reach);
            }
            Ok(StoreResumeOutcome::Existing {
                binding,
                server_version,
                creds_changed,
                open_reply_json,
            })
        }
    }
}

/// Applies rotated credentials or endpoint URL changes locally for an existing
/// Cloudflare Store binding without performing remote network probes. Callers
/// holding a Sandbox discovery guard should use this only after confirming no
/// live daemon holds the previous credentials in memory.
pub fn apply_store_update(
    home: &Path,
    params: &ResumeStoreParams<'_>,
    binding: &[u8],
) -> Result<()> {
    let name = params.store.as_str();
    address::refuse_login(params.url)?;
    let parsed = address::parse(params.url, name)?;
    validate_non_empty(params.user, "user")?;
    validate_non_empty(params.worker_token, "worker_token")?;
    validate_non_empty(params.r2_secret_key, "r2_secret_key")?;
    let _ = save_or_update_locked(home, params, &parsed, binding, None, true)?;
    Ok(())
}

fn validate_non_empty(val: &str, what: &str) -> Result<()> {
    if val.is_empty() {
        return Err(refused("InvalidInput", format!("the {what} is empty")));
    }
    if val.chars().any(|c| c.is_ascii_control()) {
        return Err(refused(
            "InvalidInput",
            format!("the {what} must not contain control characters"),
        ));
    }
    Ok(())
}

fn validate_local_compatibility(
    existing: &StoreRecord,
    name: &str,
    parsed: &ParsedAddress,
) -> Result<()> {
    match existing.kind()? {
        StoreKind::Cloudflare => {}
        StoreKind::Sqlite => {
            return Err(refused(
                "Exists",
                format!("a sqlite Store named {name} exists"),
            ));
        }
        StoreKind::Postgresql => {
            return Err(refused(
                "Exists",
                format!("a postgresql Store named {name} exists"),
            ));
        }
    }
    existing.unblocked()?;
    if let Ok(StoreRef::Cloudflare {
        store_key,
        r2_bucket,
        r2_prefix,
        ..
    }) = existing.store_ref()
    {
        if *store_key != parsed.store_key
            || *r2_bucket != parsed.r2_bucket
            || r2_prefix.trim_matches('/') != parsed.r2_prefix.trim_matches('/')
        {
            return Err(refused(
                "Conflict",
                format!(
                    "Store {name} is already connected to a different Cloudflare target ({store_key}, bucket {r2_bucket})"
                ),
            ));
        }
    }
    Ok(())
}

fn persist_new_store_locked(
    home: &Path,
    params: &ResumeStoreParams<'_>,
    parsed: &ParsedAddress,
    binding: &[u8],
    cursor: &[u8],
) -> Result<()> {
    let name = params.store.as_str();
    unclaimed_by_others(home, name, binding)?;
    crate::admin::record::store::unrecorded(
        home,
        name,
        &format!("Store {name} was not recorded: remove that folder, then connect it again"),
    )?;
    let mut record = StoreRecord::cloudflare_connected(name, params.url, params.user, parsed)
        .in_home(home)
        .with("binding", SdkValue::Bytes(binding.to_vec()))
        .with("cursor", SdkValue::Bytes(cursor.to_vec()))
        .with_new_login_revision()?;
    if let Some(machine) = params.attach_machine {
        record = record.with_attached(machine, true);
    }
    let directory = paths::store_dir(home, name);
    disk::private_dir(&directory)?;
    login::save(home, name, params.worker_token, params.r2_secret_key)?;
    if let Err(mut refusal) = record.write(home) {
        if let Err(back) = login::forget(home, name) {
            refusal.message = format!(
                "{}; its saved credentials could not be removed either ({})",
                refusal.message, back.message
            );
        }
        return Err(refusal);
    }
    Ok(())
}

/// Holds `_home_lock` across the entire read-or-create critical section so concurrent
/// multi-path `workspace.resume` invocations converge without racing `Exists`.
/// Returns `true` when an already-recorded Store had changed credentials or endpoint URL.
fn save_or_update_locked(
    home: &Path,
    params: &ResumeStoreParams<'_>,
    parsed: &ParsedAddress,
    binding: &[u8],
    cursor_if_created: Option<&[u8]>,
    allow_cred_update: bool,
) -> Result<bool> {
    let name = params.store.as_str();
    let _home_lock = layerfs_home::lock::home::take(home)?;
    if let Some(current) = StoreRecord::read(home, name)? {
        let _store_lock = crate::admin::record::store::lock(home, name)?;
        validate_local_compatibility(&current, name, parsed)?;
        if current.binding() != Some(binding) {
            return Err(refused(
                "Conflict",
                format!("Store {name} holds a different Cloudflare binding than the remote Store"),
            ));
        }
        let creds_changed = login::read(home, name)?
            .map(|s| {
                s.worker_token() != params.worker_token || s.r2_secret_key() != params.r2_secret_key
            })
            .unwrap_or(true);
        let url_changed =
            current.text("url") != Some(params.url) || current.text("user") != Some(params.user);
        if (creds_changed || url_changed) && !allow_cred_update {
            return Ok(true);
        }
        if creds_changed || url_changed {
            crate::admin::open::close::close(&current.cloudflare_key(home, name))?;
        }
        let mut updated = current
            .with("url", SdkValue::text(params.url))
            .with("user", SdkValue::text(params.user))
            .with("worker_url", SdkValue::text(&parsed.worker_url))
            .with("store_key", SdkValue::text(&parsed.store_key))
            .with("r2_endpoint", SdkValue::text(&parsed.r2_endpoint))
            .with("r2_bucket", SdkValue::text(&parsed.r2_bucket))
            .with("r2_prefix", SdkValue::text(&parsed.r2_prefix))
            .with("r2_region", SdkValue::text(&parsed.r2_region));
        if let Some(machine) = params.attach_machine {
            if !updated.is_attached(machine) {
                updated = updated.with_attached(machine, true);
            }
        }
        if creds_changed || url_changed {
            updated = updated.with_new_login_revision()?;
        }
        let kept = if creds_changed {
            let k = login::kept(home, name)?;
            if let Err(refusal) = login::save(home, name, params.worker_token, params.r2_secret_key)
            {
                if let Some(k) = k {
                    layerfs_home::secret::wipe::value(k);
                }
                return Err(refusal);
            }
            Some(k)
        } else {
            None
        };
        let written = updated.write(home);
        if let (Err(_), Some(prev)) = (&written, &kept) {
            let _ = login::put_back(home, name, prev.as_ref());
        }
        if let Some(Some(prev)) = kept {
            layerfs_home::secret::wipe::value(prev);
        }
        written?;
        return Ok(creds_changed || url_changed);
    }

    let generated;
    let cursor = match cursor_if_created {
        Some(c) => c,
        None => {
            generated = layerfs_home::record::token::random()?.to_vec();
            &generated
        }
    };
    persist_new_store_locked(home, params, parsed, binding, cursor)?;
    Ok(false)
}

/// Whether the requested project and branch exist in the Cloudflare Store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProjectBranchState {
    /// Project and branch both exist (and local `ProjectRecord` has been synced).
    Ready,
    /// Project does not exist in the remote Store.
    MissingProject,
    /// Project exists (and local `ProjectRecord` has been synced), but the branch does not.
    MissingBranch,
}

/// Opens the Cloudflare Store read-only once (populating/syncing the local `catalog.sqlite`),
/// reusing `preopened_json` from a preceding discovery probe when available, verifies whether
/// `project` and `branch` exist, and writes the local `ProjectRecord` when `project` is present.
/// Network dial and I/O timeouts are bounded by `deadline`.
pub fn inspect_project_and_branch(
    home: &Path,
    store: &StoreName,
    project: &str,
    branch: &str,
    deadline: Instant,
    preopened_json: Option<&str>,
) -> Result<ProjectBranchState> {
    let rem = deadline.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return Err(refused("Timeout", "Cloudflare Store inspect timed out"));
    }
    let record = StoreRecord::of(home, store)?;
    let identity = crate::admin::record::identity::identity_in(&record)?;
    let mut sel = open::selection(home, &record)?;
    sel.prefetch_max_packs = 0;
    sel.connect_timeout = sel.connect_timeout.min(rem);
    sel.io_timeout = sel.io_timeout.min(rem);
    let open_args =
        crate::admin::open::args::OpenArgs::cloudflare_dialled(home, store, &record, &sel);
    let service = match preopened_json {
        Some(json) => open::open_cloudflare_read_from_open_json(&open_args, &identity, json)?,
        None => open::open_cloudflare_read_args(&open_args, &identity)?,
    };
    let projects = crate::data::project::status::listing::listed(&service, false)?;
    let Some(found) = projects.into_iter().find(|p| p.name == project) else {
        drop(service);
        return Ok(ProjectBranchState::MissingProject);
    };
    {
        let _home_lock = layerfs_home::lock::home::take(home)?;
        let stack = SdkValue::text(layerfs_protocol::sdk::hex(&found.stack.to_bytes()));
        let fresh =
            crate::data::project::record::project::ProjectRecord::found(store, &found.name, stack);
        match crate::data::project::record::project::ProjectRecord::read(home, store, project)? {
            Some(existing) => existing.with_fields_of(&fresh).write(home)?,
            None => fresh.write(home)?,
        }
    }
    let listed = crate::admin::open::service::dispatch(
        &service,
        "branch.list",
        SdkValue::map([
            ("project", SdkValue::text(project)),
            ("name", SdkValue::text(branch)),
        ]),
    )?;
    drop(service);
    let has_branch = matches!(
        listed.get("items"),
        Some(SdkValue::List(items)) if items.iter().any(|item| item.get_text("branch") == Some(branch))
    );
    Ok(if has_branch {
        ProjectBranchState::Ready
    } else {
        ProjectBranchState::MissingBranch
    })
}

/// Returns `true` when the local `StoreRecord`, saved credentials, `ProjectRecord`,
/// and replicated `catalog.sqlite` (already containing non-retired rows for
/// `project` and `branch`) exist on disk and match the requested Cloudflare
/// configuration (surviving-volume sleep-wake fast-adopt eligibility).
pub fn has_surviving_catalog(
    home: &Path,
    params: &ResumeStoreParams<'_>,
    project: &str,
    branch: &str,
) -> bool {
    let name = params.store.as_str();
    let Ok(parsed) = address::parse(params.url, name) else {
        return false;
    };
    let Ok(Some(record)) = StoreRecord::read(home, name) else {
        return false;
    };
    if validate_local_compatibility(&record, name, &parsed).is_err() {
        return false;
    }
    if record.text("url") != Some(params.url) || record.text("user") != Some(params.user) {
        return false;
    }
    if let Some(machine) = params.attach_machine {
        if !record.is_attached(machine) {
            return false;
        }
    }
    let creds_match = login::read(home, name).ok().flatten().is_some_and(|s| {
        s.worker_token() == params.worker_token && s.r2_secret_key() == params.r2_secret_key
    });
    if !creds_match {
        return false;
    }
    if !matches!(
        crate::data::project::record::project::ProjectRecord::read(home, params.store, project),
        Ok(Some(_))
    ) {
        return false;
    }
    let Ok(cache_dir) = open::cache_dir(Some(home)) else {
        return false;
    };
    layerfs_persistence::CloudflareHandles::local_catalog_has_branch(
        &cache_dir,
        &parsed.store_key,
        project,
        branch,
    )
}
