//! Mount-point, daemon, binding, and lease inspection & stale-state cleanup
//! for `workspace.resume`.
use super::config::ResumeConfig;
use crate::route::send::{unmount, UnmountRequest};
use layerfs_home::disk::paths;
use layerfs_home::names::{SandboxName, HOST_ENVIRONMENT};
use layerfs_home::reply::events::Events;
use layerfs_home::reply::outcome::{failed, refused};
use layerfs_protocol::sdk::{hex, SdkRefusal, SdkValue};
use layerfs_sandbox::internal::workspace;
use layerfs_sandbox::lifecycle::registry::daemon_live;
use layerfs_sandbox::lifecycle::serve::reclaim_daemon;
use layerfs_sandbox::record::discovery::{answer, daemon_record, workspaces};
use layerfs_sandbox::record::WorkspaceRecord;
use layerfs_sandbox::route::daemon::channel::operator::{self, STORE_LEASE};
use layerfs_sandbox::route::daemon::channel::pool::{Heard, ANSWER_WAIT};
use layerfs_sandbox::route::daemon::refusal as daemon_refusal;
use layerfs_sandbox::route::machine::{Deploy, Host, Message};
use layerfs_sandbox::Daemon;
use layerfs_store::admin::record::store::StoreRecord;
use layerfs_store::backend::cloudflare::resume::{apply_store_update, ResumeStoreParams};
use std::fs;
use std::path::{Path, PathBuf};

type Result<T> = std::result::Result<T, SdkRefusal>;

/// Snapshot of an already-mounted, healthy Workspace matching the target config.
#[derive(Clone, Debug)]
pub(super) struct AlreadyMountedInfo {
    pub(super) ws: String,
    pub(super) name: String,
    pub(super) path: String,
    pub(super) workspace_id: Option<String>,
    pub(super) namespace: Option<i64>,
    pub(super) daemon_pid: Option<i64>,
    pub(super) base: Option<String>,
    pub(super) base_layer: Option<String>,
    pub(super) root: Option<String>,
    pub(super) lease_id: Option<String>,
}

/// Result of pre-mount target inspection & stale-state cleanup.
pub(super) enum MountCheck {
    AlreadyMounted(AlreadyMountedInfo),
    ReadyToMount { path: String },
}

/// Verified post-mount kernel, daemon binding, and Store lease details.
#[derive(Clone, Debug, Default)]
pub(super) struct LeaseInfo {
    pub(super) lease_id: Option<String>,
    pub(super) daemon_pid: Option<i64>,
    pub(super) workspace_id: Option<String>,
    pub(super) namespace: Option<i64>,
    pub(super) base: Option<String>,
    pub(super) base_layer: Option<String>,
    pub(super) root: Option<String>,
}

/// Resolves the mount target path via its parent (never `stat`ing the mount point
/// itself before checking `/proc/self/mountinfo` / `mount`).
pub(super) fn resolve_mount_target(raw: &str, create_parent: bool) -> Result<PathBuf> {
    let raw_path = Path::new(raw);
    let parent = raw_path.parent().ok_or_else(|| {
        refused(
            "InvalidInput",
            format!("--path {raw} has no parent directory"),
        )
    })?;
    let name = raw_path.file_name().ok_or_else(|| {
        refused(
            "InvalidInput",
            format!("--path {raw} has no directory name"),
        )
    })?;
    if create_parent {
        fs::create_dir_all(parent).map_err(|err| {
            refused(
                "InvalidInput",
                format!("cannot prepare parent folder of {raw}: {err}"),
            )
        })?;
    }
    let real_parent = parent.canonicalize().map_err(|err| {
        refused(
            "InvalidInput",
            format!("parent folder of --path {raw} cannot be resolved: {err}"),
        )
    })?;
    Ok(real_parent.join(name))
}

/// Inspects the mount point, Sandbox records, running daemon, and kernel mount table;
/// reclaims dead daemons / disconnected FUSE/NFS mounts; rejects foreign or conflicting
/// workspaces (`Conflict`); and validates an existing healthy same-workspace mount.
pub(super) fn check_and_reclaim(
    home: &Path,
    events: &mut Events<'_>,
    config: &ResumeConfig,
    canonical_path: &Path,
) -> Result<MountCheck> {
    let sandbox = config.sandbox_name();
    let canonical_str = canonical_path
        .to_str()
        .ok_or_else(|| refused("InvalidInput", "--path is not valid UTF-8"))?
        .to_owned();
    let dir = sandbox_dir_for(home, sandbox)?;
    let host_mode = config.is_host_mode();

    // First, reclaim any Workspace record whose name collides with `config.name` at
    // another path if its daemon is gone, or reject `Conflict` if live.
    if let (Some(wanted_name), true) = (config.name.as_ref(), dir.is_dir()) {
        let records = workspaces(&dir)?;
        for (_, rec) in records {
            if rec.name() == Some(wanted_name.as_str())
                && !path_matches(rec.path(), &canonical_str, &config.path)
            {
                let rec_store = rec.store().unwrap_or("");
                if rec_store.is_empty() {
                    return Err(refused(
                        "Failed",
                        format!(
                            "corrupt workspace record in sandbox `{sandbox}` at {} is missing its store name",
                            rec.path().unwrap_or("<unknown>")
                        ),
                    ));
                }
                if daemon_gone(&dir, rec_store)? {
                    if !reclaim_if_daemon_gone(
                        home,
                        sandbox,
                        rec_store,
                        rec.project().unwrap_or(""),
                        &dir,
                    )? {
                        return Err(refused(
                            "Conflict",
                            format!(
                                "workspace name `{}` is already bound in sandbox `{sandbox}` at {}",
                                wanted_name.as_str(),
                                rec.path().unwrap_or("<unknown>")
                            ),
                        ));
                    }
                } else {
                    return Err(refused(
                        "Conflict",
                        format!(
                            "workspace name `{}` is already bound in sandbox `{sandbox}` at {}",
                            wanted_name.as_str(),
                            rec.path().unwrap_or("<unknown>")
                        ),
                    ));
                }
            }
        }
    }

    // Check Workspace records matching the target path.
    if dir.is_dir() {
        let records = workspaces(&dir)?;
        for (_, rec) in records {
            if !path_matches(rec.path(), &canonical_str, &config.path) {
                continue;
            }
            let rec_store = rec.store().unwrap_or("").to_owned();
            let rec_project = rec.project().unwrap_or("").to_owned();
            let rec_branch = rec.branch().unwrap_or("").to_owned();
            let rec_path = rec.path().unwrap_or(&canonical_str).to_owned();
            let rec_name = rec
                .name()
                .map(str::to_owned)
                .or_else(|| rec.id().map(str::to_owned));

            if rec_store.is_empty() {
                return Err(refused(
                    "Failed",
                    format!("corrupt workspace record at `{rec_path}` is missing its store name"),
                ));
            }
            if daemon_gone(&dir, &rec_store)?
                && reclaim_if_daemon_gone(home, sandbox, &rec_store, &rec_project, &dir)?
            {
                clear_dead_mount_if_any(canonical_path, Path::new(&config.path), &dir)?;
                break;
            }

            // Live (or busy) daemon owns this record: enforce strict identity match.
            if !same_target_binding(config, &rec) {
                return Err(refused(
                    "Conflict",
                    format!(
                        "path {} is already bound to workspace `{rec_store}/{rec_project}` branch `{rec_branch}`",
                        canonical_str
                    ),
                ));
            }

            // Same workspace & live daemon: verify kernel mount + directory readability + daemon binding.
            let kind = mount_kind_any(canonical_path, Path::new(&config.path))?;
            let host = host_for(home, sandbox, &rec_store, &rec_project);
            let ws_handle = format!(
                "{sandbox}:{}",
                rec_name.as_deref().unwrap_or(rec.id().unwrap_or("work"))
            );
            if kind.is_some() && probe_mount_liveness(canonical_path) == MountProbe::Accessible {
                match inspect_live_mount(&host, &rec_path, config) {
                    Ok(observed) => {
                        let ws_name = rec_name
                            .unwrap_or_else(|| observed.workspace_id.clone().unwrap_or_default());
                        return Ok(MountCheck::AlreadyMounted(AlreadyMountedInfo {
                            ws: ws_handle,
                            name: ws_name,
                            path: rec_path,
                            workspace_id: observed.workspace_id,
                            namespace: observed.namespace,
                            daemon_pid: daemon_pid(&dir, &rec_store),
                            base: observed.base,
                            base_layer: observed.base_layer,
                            root: observed.root,
                            lease_id: observed.lease_id,
                        }));
                    }
                    Err(err) => {
                        // A live, accessible mounted workspace may hold dirty uncommitted changes.
                        // Never discard/unmount it on branch mismatch, lease errors, PermissionDenied,
                        // or transient daemon errors; only reclaim if the daemon actually died or the
                        // mount transport itself broke (`ENOTCONN`/`ENXIO`/`EIO`/`ESTALE`).
                        let liveness = probe_mount_liveness(canonical_path);
                        let gone = daemon_gone(&dir, &rec_store)?;
                        if !gone && liveness == MountProbe::Accessible {
                            return Err(err);
                        }
                        if gone
                            && reclaim_if_daemon_gone(
                                home,
                                sandbox,
                                &rec_store,
                                &rec_project,
                                &dir,
                            )?
                        {
                            clear_dead_mount_if_any(canonical_path, Path::new(&config.path), &dir)?;
                            break;
                        }
                        if liveness == MountProbe::Accessible {
                            return Err(err);
                        }
                    }
                }
            }

            // Kernel mount is missing or wedged on an otherwise matching live daemon:
            // unmount the broken entry explicitly so recovery can mount cleanly.
            let unmount_req = UnmountRequest {
                ws: ws_handle,
                discard: Some(true),
                force: Some(true),
                scope: None,
            };
            unmount(home, events, &unmount_req)?;
            clear_dead_mount_if_any(canonical_path, Path::new(&config.path), &dir)?;
            break;
        }
    }

    // No active WorkspaceRecord claims this path now. Check kernel mount table directly
    // (covers stateless container restart leaving a disconnected FUSE/NFS mount behind).
    if let Some(kind) = mount_kind_any(canonical_path, Path::new(&config.path))? {
        let is_fuse_or_nfs = kind.starts_with("fuse") || kind == "nfs";
        if is_fuse_or_nfs && probe_mount_liveness(canonical_path) == MountProbe::Disconnected {
            clear_dead_mount_if_any(canonical_path, Path::new(&config.path), &dir)?;
        } else {
            return Err(refused(
                "Conflict",
                format!(
                    "path {canonical_str} already has an active `{kind}` mount not managed by this workspace"
                ),
            ));
        }
    }

    prepare_empty_mount_dir(canonical_path, host_mode)?;
    Ok(MountCheck::ReadyToMount {
        path: canonical_str,
    })
}

/// Validates an active mount + daemon binding + kernel readability
/// after `workspace.mount` (without issuing a `STORE_LEASE` RPC yet).
pub(super) fn verify_mounted(
    home: &Path,
    config: &ResumeConfig,
    mount_path: &str,
) -> Result<LeaseInfo> {
    let host = host_for(
        home,
        config.sandbox_name(),
        config.store.as_str(),
        &config.project,
    );
    let path_obj = Path::new(mount_path);
    let kind = mount_kind_any(path_obj, Path::new(&config.path))?;
    if kind.is_none() {
        return Err(refused(
            "Failed",
            format!("workspace mount verification failed: `{mount_path}` is not present in kernel mount table"),
        ));
    }
    if probe_mount_liveness(path_obj) == MountProbe::Disconnected {
        return Err(refused(
            "Failed",
            format!(
                "workspace mount verification failed: `{mount_path}` mount transport disconnected"
            ),
        ));
    }
    inspect_live_mount(&host, mount_path, config)
}

/// Refreshes and validates the Cloudflare Store mount lease for an already-mounted
/// workspace without repeating mount-table or `observe` checks.
pub(super) fn refresh_store_lease(home: &Path, config: &ResumeConfig) -> Result<Option<String>> {
    let host = host_for(
        home,
        config.sandbox_name(),
        config.store.as_str(),
        &config.project,
    );
    let state = daemon_live(&host, &host.store)?;
    let mut control = state.controls.lend()?;
    call_store_lease(&mut control, true)
}

/// Ensures rotated Cloudflare credentials or endpoint URL changes never overwrite
/// saved local Store secrets underneath a live daemon serving active workspaces.
/// When no live daemon serves workspaces for `config.store` (stopping any idle
/// zero-workspace daemon cleanly under the discovery guard), applies the update.
pub(super) fn rotate_store_credentials_safely(
    home: &Path,
    config: &ResumeConfig,
    params: &ResumeStoreParams<'_>,
    binding: &[u8],
) -> Result<()> {
    let sandbox = config.sandbox_name();
    let store = config.store.as_str();
    let sandbox_dir = sandbox_dir_for(home, sandbox)?;
    let _guard = layerfs_store::data::project::record::discovery::guard(&sandbox_dir)?;
    let host = host_for(home, sandbox, store, &config.project);
    if !daemon_gone(&sandbox_dir, store)? {
        let bound_sibling = workspaces(&sandbox_dir)?
            .into_iter()
            .filter_map(|(_, rec)| {
                (rec.store() == Some(store)).then(|| {
                    rec.name()
                        .or_else(|| rec.path())
                        .unwrap_or("<workspace>")
                        .to_owned()
                })
            })
            .collect::<Vec<_>>();
        if !bound_sibling.is_empty() {
            return Err(refused(
                "Conflict",
                format!(
                    "Store `{store}` credentials or endpoint changed while a live daemon in `{sandbox}` still serves sibling workspace(s) ({}); unmount them first before rotating credentials",
                    bound_sibling.join(", ")
                ),
            ));
        }
        let state = daemon_live(&host, store).map_err(|err| {
            refused(
                "Conflict",
                format!(
                    "Store `{store}` credentials or endpoint changed while its daemon in `{sandbox}` is active/busy ({})",
                    err.message
                ),
            )
        })?;
        let has_live_mounts = !state
            .mounts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty();
        if has_live_mounts {
            return Err(refused(
                "Conflict",
                format!(
                    "Store `{store}` credentials or endpoint changed while a live daemon in `{sandbox}` still holds mounted workspace(s); unmount them first before rotating credentials"
                ),
            ));
        }
        drop(state);
        reclaim_daemon(&host, store)?;
    } else if daemon_record(&sandbox_dir, store)?.is_some() {
        reclaim_daemon(&host, store)?;
    }
    apply_store_update(home, params, binding)
}

fn inspect_live_mount(host: &Host, mount_path: &str, config: &ResumeConfig) -> Result<LeaseInfo> {
    let state = daemon_live(host, &host.store)?;
    let mounted = state.workspace(mount_path)?;
    let mut control = state.controls.lend()?;
    let observed = workspace(&mut control)
        .observe(&mounted)
        .map_err(daemon_refusal::failure)?;

    let ready = observed
        .status
        .kernel
        .as_ref()
        .and_then(|kernel| kernel.ready.as_ref());
    if ready.is_none() {
        return Err(refused(
            "Failed",
            format!("daemon reports `{mount_path}` has no active kernel mount receipt"),
        ));
    }
    if observed.status.binding.branch.name.as_str() != config.branch {
        return Err(refused(
            "Conflict",
            format!(
                "mounted workspace `{mount_path}` is bound to branch `{}` instead of `{}`",
                observed.status.binding.branch.name.as_str(),
                config.branch
            ),
        ));
    }

    let binding = &observed.status.binding;
    let dir = sandbox_dir_for(&host.home, config.sandbox_name()).ok();
    Ok(LeaseInfo {
        lease_id: None,
        daemon_pid: dir.as_deref().and_then(|d| daemon_pid(d, &host.store)),
        workspace_id: Some(hex(&mounted.bound.token.workspace.to_bytes())),
        namespace: Some(mounted.bound.token.namespace),
        base: binding.branch.head_commit.map(|id| hex(id.as_slice())),
        base_layer: Some(hex(binding.branch.base_layer.as_slice())),
        root: Some(hex(binding.effective_root.as_bytes())),
    })
}

fn call_store_lease(
    control: &mut layerfs_sandbox::route::daemon::channel::pool::Lease<'_>,
    refresh_lease: bool,
) -> Result<Option<String>> {
    let lease_val = operator::call(
        control,
        STORE_LEASE,
        SdkValue::map([("refresh", SdkValue::Bool(refresh_lease))]),
    )
    .map_err(|err| match err {
        layerfs_sandbox::SdkError::Refused(r) => r,
        other => refused("Unavailable", format!("daemon lease check failed: {other}")),
    })?;

    let active = lease_val.get_bool("active");
    if refresh_lease && !active {
        let msg = lease_val
            .get_text("error")
            .unwrap_or("Cloudflare Store mount lease is not active");
        return Err(refused("Unavailable", msg.to_owned()));
    }
    Ok(lease_val.get_text("lease_id").map(str::to_owned))
}

fn prepare_empty_mount_dir(path: &Path, host_mode: bool) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(path).map_err(|create_err| {
                refused(
                    "InvalidInput",
                    format!(
                        "cannot create mount directory {}: {create_err}",
                        path.display()
                    ),
                )
            })?;
        }
        Err(err) => {
            return Err(refused(
                "InvalidInput",
                format!("--path {} cannot be inspected: {err}", path.display()),
            ));
        }
        Ok(meta) => {
            if !meta.is_dir() {
                return Err(refused(
                    "InvalidInput",
                    format!("--path {} is not a directory", path.display()),
                ));
            }
            if host_mode
                && std::os::unix::fs::MetadataExt::uid(&meta) != layerfs_home::lock::flock::euid()
            {
                return Err(refused(
                    "InvalidInput",
                    format!("--path {} is not a directory you own", path.display()),
                ));
            }
            let mut entries = fs::read_dir(path).map_err(|err| {
                refused(
                    "InvalidInput",
                    format!("--path {} cannot be read: {err}", path.display()),
                )
            })?;
            if entries.next().is_some() {
                return Err(refused(
                    "Conflict",
                    format!(
                        "--path {} is not empty: a Workspace mounts at an empty directory",
                        path.display()
                    ),
                ));
            }
        }
    }
    Ok(())
}

fn clear_dead_mount_if_any(canonical: &Path, raw: &Path, sandbox_dir: &Path) -> Result<()> {
    let mut points = Vec::new();
    if Daemon::mount_kind(canonical).map_err(failed)?.is_some() {
        points.push(canonical.to_path_buf());
    }
    if raw != canonical && Daemon::mount_kind(raw).map_err(failed)?.is_some() {
        points.push(raw.to_path_buf());
    }
    if points.is_empty() {
        return Ok(());
    }
    let home = sandbox_dir.join("workspaces");
    Daemon::clear_mounts(&points, Some(&home)).map_err(|err| {
        refused(
            "Failed",
            format!("clearing leftover mount at {}: {err}", canonical.display()),
        )
    })?;
    if mount_kind_any(canonical, raw)?.is_some() {
        return Err(refused(
            "Failed",
            format!(
                "leftover mount at {} remains mounted after cleanup",
                canonical.display()
            ),
        ));
    }
    Ok(())
}

fn mount_kind_any(canonical: &Path, raw: &Path) -> Result<Option<String>> {
    if let Some(kind) = Daemon::mount_kind(canonical).map_err(failed)? {
        return Ok(Some(kind));
    }
    if raw != canonical {
        return Daemon::mount_kind(raw).map_err(failed);
    }
    Ok(None)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum MountProbe {
    Accessible,
    Disconnected,
}

fn is_disconnected_errno(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::NotConnected {
        return true;
    }
    let Some(code) = err.raw_os_error() else {
        return false;
    };
    #[cfg(target_os = "linux")]
    const CODES: &[i32] = &[107, 6, 5, 116]; // ENOTCONN, ENXIO, EIO, ESTALE
    #[cfg(target_os = "macos")]
    const CODES: &[i32] = &[57, 6, 5, 70]; // ENOTCONN, ENXIO, EIO, ESTALE
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    const CODES: &[i32] = &[6, 5];
    CODES.contains(&code)
}

/// Probes mount transport health without conflating `PermissionDenied` (`chmod 000`) with a
/// broken kernel mount.
pub(super) fn probe_mount_liveness(path: &Path) -> MountProbe {
    match fs::read_dir(path) {
        Ok(_) => match fs::symlink_metadata(path.join(".layerfs_mount_probe")) {
            Ok(_) => MountProbe::Accessible,
            Err(err) if is_disconnected_errno(&err) => MountProbe::Disconnected,
            Err(_) => MountProbe::Accessible,
        },
        Err(err) if is_disconnected_errno(&err) => MountProbe::Disconnected,
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            match fs::symlink_metadata(path) {
                Err(meta_err) if is_disconnected_errno(&meta_err) => MountProbe::Disconnected,
                _ => MountProbe::Accessible,
            }
        }
        Err(_) => MountProbe::Accessible,
    }
}

/// Acquires the Sandbox discovery guard and re-checks `daemon_gone` before calling `reclaim_daemon`
/// so a concurrent mount/resume on a sibling path is never killed mid-flight.
pub(super) fn reclaim_if_daemon_gone(
    home: &Path,
    sandbox: &str,
    store: &str,
    project: &str,
    sandbox_dir: &Path,
) -> Result<bool> {
    if store.is_empty() {
        return Err(refused(
            "Failed",
            format!("cannot reclaim daemon in sandbox `{sandbox}`: empty store name"),
        ));
    }
    let _guard = layerfs_store::data::project::record::discovery::guard(sandbox_dir)?;
    if !daemon_gone(sandbox_dir, store)? {
        return Ok(false);
    }
    let host = host_for(home, sandbox, store, project);
    reclaim_daemon(&host, store)?;
    Ok(true)
}

pub(super) fn daemon_gone(sandbox_dir: &Path, store: &str) -> Result<bool> {
    if store.is_empty() {
        return Ok(true);
    }
    match answer(sandbox_dir, store, ANSWER_WAIT)? {
        None | Some(Heard::Gone(_)) => Ok(true),
        Some(Heard::Answered(_) | Heard::Unreadable | Heard::Busy(_)) => Ok(false),
    }
}

fn daemon_pid(sandbox_dir: &Path, store: &str) -> Option<i64> {
    daemon_record(sandbox_dir, store)
        .ok()
        .flatten()
        .and_then(|r| r.pid())
}

fn path_matches(recorded: Option<&str>, canonical: &str, raw: &str) -> bool {
    let Some(r) = recorded else {
        return false;
    };
    if r == canonical || r == raw {
        return true;
    }
    let rec_path = Path::new(r);
    if let (Some(parent), Some(name)) = (rec_path.parent(), rec_path.file_name()) {
        if let Ok(real_parent) = parent.canonicalize() {
            return real_parent.join(name) == Path::new(canonical);
        }
    }
    false
}

fn same_target_binding(config: &ResumeConfig, rec: &WorkspaceRecord) -> bool {
    let name_ok = match &config.name {
        Some(expected) => rec.name() == Some(expected.as_str()),
        None => true,
    };
    rec.store() == Some(config.store.as_str())
        && rec.project() == Some(config.project.as_str())
        && rec.branch() == Some(config.branch.as_str())
        && name_ok
}

fn sandbox_dir_for(home: &Path, sandbox: &str) -> Result<PathBuf> {
    let name = SandboxName::parse(sandbox)?;
    Ok(paths::sandbox_dir(home, &name))
}

pub(super) fn host_for(home: &Path, sandbox: &str, store: &str, project: &str) -> Host {
    let host_mode = sandbox == HOST_ENVIRONMENT;
    let backend = if cfg!(target_os = "macos") || host_mode {
        "process"
    } else {
        "namespaces"
    };
    let prefix = layerfs_home::disk::opened(home)
        .ok()
        .map(|h| layerfs_home::names::provider_prefix(&h.id));
    let store_record = StoreRecord::read(home, store).ok().flatten();
    Host {
        home: home.to_path_buf(),
        store: store.to_owned(),
        project: project.to_owned(),
        sandbox: Some(sandbox.to_owned()),
        store_record,
        store_path: None,
        deploy: Some(Deploy {
            sandbox: Some(backend.to_owned()),
            local_dir: Some(paths::run_root(home).display().to_string()),
            container_prefix: prefix,
            ..Deploy::default()
        }),
        postgresql: None,
        message: Message::Absent,
        started: None,
        reach_hint: None,
        cloudflare: None,
        cloudflare_others: Vec::new(),
        others: Vec::new(),
    }
}
