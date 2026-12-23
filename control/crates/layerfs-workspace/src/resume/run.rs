//! Single-call Workspace recovery orchestration (`workspace.resume`).
use super::config::{self, ResumeConfig};
use super::inspect::{
    check_and_reclaim, probe_mount_liveness, reclaim_if_daemon_gone, refresh_store_lease,
    resolve_mount_target, rotate_store_credentials_safely, verify_mounted, MountCheck, MountProbe,
};
use super::steps::StepRecorder;
use crate::route::send::{mount, unmount, MountRequest, UnmountRequest};
use layerfs_home::disk::paths;
use layerfs_home::lock::flock;
use layerfs_home::names::{ProjectRef, HOST_MACHINE};
use layerfs_home::reply::events::Events;
use layerfs_home::reply::outcome::{refused, Outcome};
use layerfs_home::secret::wipe;
use layerfs_protocol::sdk::{SdkRefusal, SdkValue};
use layerfs_store::backend::cloudflare::resume::{
    ensure_store, has_surviving_catalog, inspect_project_and_branch, ProjectBranchState,
    ResumeStoreParams, StoreResumeOutcome,
};
use layerfs_store::data::branch::{fork, BranchFork};
use layerfs_store::data::project::init::run::{init, ProjectInit};
use std::fmt;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, SdkRefusal>;

/// Input for `workspace.resume`. Credentials in `config_json` are wiped on `Drop`.
#[derive(Clone, Default)]
pub struct ResumeRequest {
    pub config_json: String,
    pub path: Option<String>,
    pub timeout_ms: Option<i64>,
    pub caller: Option<String>,
}

impl fmt::Debug for ResumeRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResumeRequest")
            .field("config_bytes", &self.config_json.len())
            .field("path", &self.path)
            .field("timeout_ms", &self.timeout_ms)
            .field("caller", &self.caller)
            .finish()
    }
}

impl Drop for ResumeRequest {
    fn drop(&mut self) {
        wipe::text(std::mem::take(&mut self.config_json));
    }
}

struct ResumeLockGuard {
    file: fs::File,
}

impl Drop for ResumeLockGuard {
    fn drop(&mut self) {
        flock::unlock(&self.file);
    }
}

/// Executes single-call stateful/stateless Workspace recovery.
pub fn resume(home: &Path, events: &mut Events<'_>, request: &ResumeRequest) -> Outcome {
    let call_started = Instant::now();
    let mut steps = StepRecorder::default();

    let t_cfg = Instant::now();
    let config = match config::parse(
        &request.config_json,
        request.path.as_deref(),
        request.timeout_ms,
    ) {
        Ok(cfg) => {
            steps.ok("config", t_cfg);
            cfg
        }
        Err(err) => return Err(steps.fail("config", t_cfg, err)),
    };
    let deadline = call_started + config.timeout;

    let t_home = Instant::now();
    if let Err(err) = prepare_home_and_sandbox(home, events, &config) {
        return Err(steps.fail("home", t_home, err));
    }
    steps.ok("home", t_home);
    if let Err(err) = check_deadline(deadline, "home") {
        return Err(steps.fail("home", t_home, err));
    }

    let t_resolve = Instant::now();
    let canonical_target = match resolve_mount_target(&config.path, true) {
        Ok(p) => p,
        Err(err) => return Err(steps.fail("mount_check", t_resolve, err)),
    };
    let canonical_str = canonical_target
        .to_str()
        .ok_or_else(|| refused("InvalidInput", "--path is not valid UTF-8"))
        .map_err(|err| steps.fail("mount_check", t_resolve, err))?
        .to_owned();

    let run_root = paths::run_root(home);
    let t_lock = Instant::now();
    let _target_lock = match acquire_flock(
        &run_root,
        "resume-locks",
        &format!("{}\0{canonical_str}", config.sandbox_name()),
        &format!("concurrent resume on `{canonical_str}`"),
        deadline,
    ) {
        Ok(guard) => {
            steps.ok("lock", t_lock);
            guard
        }
        Err(err) => return Err(steps.fail("lock", t_lock, err)),
    };

    let t_check = Instant::now();
    let mount_check = match check_and_reclaim(home, events, &config, &canonical_target) {
        Ok(check) => {
            steps.ok("mount_check", t_check);
            check
        }
        Err(err) => return Err(steps.fail("mount_check", t_check, err)),
    };
    if let Err(err) = check_deadline(deadline, "mount_check") {
        return Err(steps.fail("mount_check", t_check, err));
    }

    let attach_machine = Some(HOST_MACHINE.to_owned());

    if let MountCheck::AlreadyMounted(info) = mount_check {
        let t_probe = Instant::now();
        let store_params = store_params(&config, attach_machine.as_deref(), deadline, false, false);
        match ensure_store(home, &store_params) {
            Ok(StoreResumeOutcome::Missing { .. }) => {
                return Ok(steps.missing(
                    "store_probe",
                    "store",
                    t_probe,
                    call_started,
                    format!("Cloudflare Store `{}` was not found remotely", config.store),
                ));
            }
            Ok(StoreResumeOutcome::Existing {
                creds_changed: true,
                ..
            }) => {
                return Err(steps.fail(
                    "store_probe",
                    t_probe,
                    refused(
                        "Conflict",
                        format!(
                            "Store `{}` credentials or endpoint changed while workspace `{}` is still mounted with the previous daemon; unmount `{}` (commit changes first if needed) and re-run `workspace resume` to apply updated credentials",
                            config.store.as_str(),
                            info.ws,
                            info.ws,
                        ),
                    ),
                ));
            }
            Ok(_) => steps.ok("store_probe", t_probe),
            Err(err) => return Err(steps.fail("store_probe", t_probe, err)),
        }
        if let Err(err) = check_deadline(deadline, "store_probe") {
            return Err(steps.fail("store_probe", t_probe, err));
        }

        let t_lease = Instant::now();
        let lease_id = match refresh_store_lease(home, &config) {
            Ok(lease_id) => {
                steps.ok("lease", t_lease);
                lease_id
            }
            Err(err) => return Err(steps.fail("lease", t_lease, err)),
        };
        if let Err(err) = check_deadline(deadline, "lease") {
            return Err(steps.fail("lease", t_lease, err));
        }

        let qualified_project = format!("{}/{}", config.store, config.project);
        let duration_ms = elapsed_ms(call_started);
        return Ok(SdkValue::map([
            ("ok", SdkValue::Bool(true)),
            ("outcome", SdkValue::text("already_mounted")),
            ("ws", SdkValue::text(&info.ws)),
            ("sandbox", SdkValue::text(config.sandbox_name())),
            ("name", SdkValue::text(&info.name)),
            ("path", SdkValue::text(&info.path)),
            ("project", SdkValue::text(qualified_project)),
            ("store", SdkValue::text(config.store.as_str())),
            ("branch", SdkValue::text(&config.branch)),
            ("base", SdkValue::opt_text(info.base)),
            ("base_layer", SdkValue::opt_text(info.base_layer)),
            ("root", SdkValue::opt_text(info.root)),
            ("workspace_id", SdkValue::opt_text(info.workspace_id)),
            (
                "namespace",
                info.namespace.map(SdkValue::Int).unwrap_or(SdkValue::Null),
            ),
            (
                "daemon_pid",
                info.daemon_pid.map(SdkValue::Int).unwrap_or(SdkValue::Null),
            ),
            ("lease_id", SdkValue::opt_text(lease_id.or(info.lease_id))),
            ("last_completed_step", SdkValue::text("lease")),
            ("steps", steps.steps_sdk()),
            ("duration_ms", SdkValue::Int(duration_ms)),
        ]));
    }

    let MountCheck::ReadyToMount { path: mount_path } = mount_check else {
        unreachable!();
    };

    // Serialize Store probe/init, catalog inspection, and conditional project/branch
    // creation per `(home, store)` so concurrent cold multi-path callers never collide
    // on `LocalCatalog` SQLite (`busy_timeout = 0`) or `/v1/init` before `mount`.
    let t_probe = Instant::now();
    let store_lock = match acquire_flock(
        &run_root,
        "resume-store-locks",
        config.store.as_str(),
        &format!("concurrent initialization of Store `{}`", config.store),
        deadline,
    ) {
        Ok(guard) => guard,
        Err(err) => return Err(steps.fail("store_probe", t_probe, err)),
    };

    let store_params = store_params(
        &config,
        attach_machine.as_deref(),
        deadline,
        config.create_if_missing.store,
        false,
    );
    let qualified_project = format!("{}/{}", config.store, config.project);
    let mount_req = MountRequest {
        project: qualified_project.clone(),
        sandbox: config.sandbox.clone().unwrap_or_default(),
        host: config.is_host_mode(),
        path: Some(mount_path.clone()),
        branch: Some(config.branch.clone()),
        name: config.name.as_ref().map(|n| n.as_str().to_owned()),
        writeback: config.writeback,
        force: config.force,
        caller: request.caller.clone(),
    };

    // Surviving-volume sleep-wake fast-adopt (`V-02`): when `StoreRecord`,
    // matching credentials, `ProjectRecord`, and `catalog.sqlite` already
    // exist on disk containing the target branch (verified read-only with zero
    // network calls), drop `store_lock`, record `store_probe`, and mount once
    // directly so the respawned daemon delta-syncs `catalog.sqlite` in 1 RTT.
    // Every `mount()` error is propagated directly — never swallowed or retried.
    let (t_mount, mounted) = if has_surviving_catalog(
        home,
        &store_params,
        &config.project,
        &config.branch,
    ) {
        steps.ok("store_probe", t_probe);
        drop(store_lock);
        let t_fast_mount = Instant::now();
        let mounted = match mount(home, events, &mount_req) {
            Ok(m) => {
                steps.ok("mount", t_fast_mount);
                m
            }
            Err(err) => return Err(steps.fail("mount", t_fast_mount, err)),
        };
        (t_fast_mount, mounted)
    } else {
        // Probe Store (and initialize only if missing AND explicitly permitted).
        // Never overwrite credentials/URL on disk before verifying no live daemon holds old secrets.
        let preopened_json = match ensure_store(home, &store_params) {
            Ok(StoreResumeOutcome::Missing { .. }) => {
                return Ok(steps.missing(
                    "store_probe",
                    "store",
                    t_probe,
                    call_started,
                    format!(
                        "Cloudflare Store `{}` is not initialized remotely and create_if_missing.store is false",
                        config.store
                    ),
                ));
            }
            Ok(StoreResumeOutcome::Existing {
                binding,
                creds_changed: true,
                open_reply_json,
                ..
            }) => {
                if let Err(err) =
                    rotate_store_credentials_safely(home, &config, &store_params, &binding)
                {
                    return Err(steps.fail("store_probe", t_probe, err));
                }
                steps.ok("store_probe", t_probe);
                open_reply_json
            }
            Ok(StoreResumeOutcome::Existing {
                open_reply_json, ..
            }) => {
                steps.ok("store_probe", t_probe);
                open_reply_json
            }
            Ok(StoreResumeOutcome::Created { .. }) => {
                steps.ok("store_probe", t_probe);
                None
            }
            Err(err) => return Err(steps.fail("store_probe", t_probe, err)),
        };
        if let Err(err) = check_deadline(deadline, "store_probe") {
            return Err(steps.fail("store_probe", t_probe, err));
        }

        let t_inspect = Instant::now();

        // Inspect project and branch in one read-only catalog sync.
        let pb_state = match inspect_project_and_branch(
            home,
            &config.store,
            &config.project,
            &config.branch,
            deadline,
            preopened_json.as_deref(),
        ) {
            Ok(state) => {
                steps.ok("store_inspect", t_inspect);
                state
            }
            Err(err) => return Err(steps.fail("store_inspect", t_inspect, err)),
        };
        if let Err(err) = check_deadline(deadline, "store_inspect") {
            return Err(steps.fail("store_inspect", t_inspect, err));
        }

        let project_ref = ProjectRef::parse(&qualified_project)
            .map_err(|err| steps.fail("store_inspect", t_inspect, err))?;

        let mut need_branch_fork = false;
        match pb_state {
            ProjectBranchState::Ready => {}
            ProjectBranchState::MissingProject => {
                if !config.create_if_missing.project {
                    return Ok(steps.missing(
                        "store_inspect",
                        "project",
                        t_inspect,
                        call_started,
                        format!(
                            "project `{qualified_project}` does not exist and create_if_missing.project is false"
                        ),
                    ));
                }
                let t_proj = Instant::now();
                if let Err(err) =
                    create_project(home, events, &project_ref, config.seed_dir.as_deref())
                {
                    if config.seed_dir.is_none()
                        && (err.code == "NameTaken" || err.code == "Exists")
                    {
                        match inspect_project_and_branch(
                            home,
                            &config.store,
                            &config.project,
                            &config.branch,
                            deadline,
                            None,
                        ) {
                            Ok(ProjectBranchState::Ready) => {
                                steps.ok("project_init", t_proj);
                                need_branch_fork = false;
                            }
                            Ok(ProjectBranchState::MissingBranch) => {
                                steps.ok("project_init", t_proj);
                                need_branch_fork = true;
                            }
                            Ok(ProjectBranchState::MissingProject) => {
                                return Err(steps.fail("project_init", t_proj, err));
                            }
                            Err(inspect_err) => {
                                return Err(steps.fail("project_init", t_proj, inspect_err));
                            }
                        }
                    } else {
                        return Err(steps.fail("project_init", t_proj, err));
                    }
                } else {
                    steps.ok("project_init", t_proj);
                    need_branch_fork = true;
                }
                if let Err(err) = check_deadline(deadline, "project_init") {
                    return Err(steps.fail("project_init", t_proj, err));
                }
            }
            ProjectBranchState::MissingBranch => {
                need_branch_fork = true;
            }
        }

        if need_branch_fork {
            if !config.create_if_missing.branch {
                return Ok(steps.missing(
                    "store_inspect",
                    "branch",
                    t_inspect,
                    call_started,
                    format!(
                        "branch `{}` in `{qualified_project}` does not exist and create_if_missing.branch is false",
                        config.branch
                    ),
                ));
            }
            let t_fork = Instant::now();
            let fork_req = BranchFork {
                project: qualified_project.clone(),
                name: config.branch.clone(),
                from: Some(config.from.clone()),
                at: None,
                ensure: true,
            };
            if let Err(err) = layerfs_store::admin::open::cache::with_one_shot(true, || {
                fork(home, events, &fork_req)
            }) {
                if err.code == "Exists" || err.code == "NameTaken" {
                    match inspect_project_and_branch(
                        home,
                        &config.store,
                        &config.project,
                        &config.branch,
                        deadline,
                        None,
                    ) {
                        Ok(ProjectBranchState::Ready) => steps.ok("branch_fork", t_fork),
                        Ok(_) => return Err(steps.fail("branch_fork", t_fork, err)),
                        Err(inspect_err) => {
                            return Err(steps.fail("branch_fork", t_fork, inspect_err));
                        }
                    }
                } else {
                    return Err(steps.fail("branch_fork", t_fork, err));
                }
            } else {
                steps.ok("branch_fork", t_fork);
            }
            if let Err(err) = check_deadline(deadline, "branch_fork") {
                return Err(steps.fail("branch_fork", t_fork, err));
            }
        }
        drop(store_lock);

        // Mount the workspace.
        let t_mount = Instant::now();
        let mounted = match mount(home, events, &mount_req) {
            Ok(m) => {
                steps.ok("mount", t_mount);
                m
            }
            Err(err) => return Err(steps.fail("mount", t_mount, err)),
        };
        (t_mount, mounted)
    };

    if let Err(err) = check_deadline(deadline, "mount") {
        rollback_mount(home, events, &mounted.ws, &config, &mount_path);
        return Err(steps.fail("mount", t_mount, err));
    }

    // Verify daemon, actual kernel mount, and workspace binding (`verify`), then
    // refresh the live Cloudflare Store mount lease (`lease`).
    let t_verify = Instant::now();
    let verified = match verify_mounted(home, &config, &mount_path) {
        Ok(v) => {
            steps.ok("verify", t_verify);
            v
        }
        Err(err) => {
            rollback_mount(home, events, &mounted.ws, &config, &mount_path);
            return Err(steps.fail("verify", t_verify, err));
        }
    };
    if let Err(err) = check_deadline(deadline, "verify") {
        rollback_mount(home, events, &mounted.ws, &config, &mount_path);
        return Err(steps.fail("verify", t_verify, err));
    }

    let t_lease = Instant::now();
    let lease_id = match refresh_store_lease(home, &config) {
        Ok(lease_id) => {
            steps.ok("lease", t_lease);
            lease_id
        }
        Err(err) => {
            rollback_mount(home, events, &mounted.ws, &config, &mount_path);
            return Err(steps.fail("lease", t_lease, err));
        }
    };
    if let Err(err) = check_deadline(deadline, "lease") {
        rollback_mount(home, events, &mounted.ws, &config, &mount_path);
        return Err(steps.fail("lease", t_lease, err));
    }

    let ws_name = mounted
        .ws
        .split_once(':')
        .map(|(_, n)| n.to_owned())
        .or_else(|| config.name.as_ref().map(|n| n.as_str().to_owned()))
        .unwrap_or_else(|| config.branch.clone());

    let duration_ms = elapsed_ms(call_started);
    Ok(SdkValue::map([
        ("ok", SdkValue::Bool(true)),
        ("outcome", SdkValue::text("resumed")),
        ("ws", SdkValue::text(&mounted.ws)),
        ("sandbox", SdkValue::text(config.sandbox_name())),
        ("name", SdkValue::text(ws_name)),
        ("path", SdkValue::text(&mount_path)),
        ("project", SdkValue::text(qualified_project)),
        ("store", SdkValue::text(config.store.as_str())),
        ("branch", SdkValue::text(&config.branch)),
        (
            "base",
            SdkValue::opt_text(
                verified
                    .base
                    .or_else(|| mounted.answer.get_text("base").map(str::to_owned)),
            ),
        ),
        (
            "base_layer",
            SdkValue::opt_text(
                verified
                    .base_layer
                    .or_else(|| mounted.answer.get_text("baseLayer").map(str::to_owned)),
            ),
        ),
        (
            "root",
            SdkValue::opt_text(
                verified
                    .root
                    .or_else(|| mounted.answer.get_text("root").map(str::to_owned)),
            ),
        ),
        (
            "workspace_id",
            SdkValue::opt_text(
                verified
                    .workspace_id
                    .or_else(|| mounted.answer.get_text("workspace").map(str::to_owned)),
            ),
        ),
        (
            "namespace",
            verified
                .namespace
                .or_else(|| match mounted.answer.get("namespace") {
                    Some(SdkValue::Int(n)) => Some(*n),
                    _ => None,
                })
                .map(SdkValue::Int)
                .unwrap_or(SdkValue::Null),
        ),
        (
            "daemon_pid",
            verified
                .daemon_pid
                .map(SdkValue::Int)
                .unwrap_or(SdkValue::Null),
        ),
        (
            "lease_id",
            SdkValue::opt_text(lease_id.or(verified.lease_id)),
        ),
        ("last_completed_step", SdkValue::text("lease")),
        ("steps", steps.steps_sdk()),
        ("duration_ms", SdkValue::Int(duration_ms)),
    ]))
}

fn prepare_home_and_sandbox(
    home: &Path,
    events: &mut Events<'_>,
    config: &ResumeConfig,
) -> Result<()> {
    if !config.is_host_mode() {
        return Err(refused(
            "InvalidInput",
            "workspace.resume runs in host mode (`--host`) only",
        ));
    }
    if !cfg!(any(target_os = "linux", target_os = "macos")) {
        return Err(refused(
            "Unsupported",
            "--host mounts on this host's own OS, which this build runs on macOS and Linux only",
        ));
    }
    if flock::euid() == 0 {
        return Err(refused(
            "Unsupported",
            "--host runs a Workspace's daemon and commands as the calling user, never as root",
        ));
    }
    if config.writeback && cfg!(target_os = "macos") {
        return Err(refused(
            "Unsupported",
            "this host serves its Workspaces over NFS, which has no kernel writeback cache: mount without writeback",
        ));
    }

    if layerfs_home::disk::guest::is_root(home) {
        let _ = layerfs_home::disk::open(home)?;
    } else {
        // Inspect layout read-only first so Foreign / Container / WorkerRoot /
        // DataWithoutMarker homes refuse without writing `layerfs.lock` or dotfiles.
        use layerfs_home::disk::layout::{
            container, data_without_marker, detect, foreign, worker_root, Layout,
        };
        match detect(home)? {
            Layout::Empty | Layout::Current(_) => {
                // Serialize home creation + built-in machine registration inside `<home>/layerfs.lock`
                // without ever writing lockfiles into `home.parent()`.
                let _home_lock = layerfs_home::lock::home::take(home)?;
                let opened = layerfs_home::disk::open(home)?;
                #[cfg(feature = "machine")]
                layerfs_machine::ensure_built_ins(home, &opened.id)?;
                #[cfg(not(feature = "machine"))]
                let _ = opened;
            }
            Layout::Foreign => return Err(foreign(home)),
            Layout::Container => return Err(container(home)),
            Layout::WorkerRoot => return Err(worker_root(home)),
            Layout::DataWithoutMarker => return Err(data_without_marker(home)),
        }
    }

    layerfs_sandbox::lifecycle::ensure_host(
        home,
        events,
        layerfs_sandbox::route::machine::dispatch::unclosing,
    )?;
    Ok(())
}

fn acquire_flock(
    base_dir: &Path,
    subdir: &str,
    key_input: &str,
    label: &str,
    deadline: Instant,
) -> Result<ResumeLockGuard> {
    let lock_dir = base_dir.join(subdir);
    fs::create_dir_all(&lock_dir)
        .map_err(|e| refused("Failed", format!("cannot create lock folder: {e}")))?;
    let key = fnv1a_hex(key_input);
    acquire_flock_at(&lock_dir.join(format!("{key}.lock")), label, deadline)
}

fn acquire_flock_at(lock_path: &Path, label: &str, deadline: Instant) -> Result<ResumeLockGuard> {
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(lock_path)
        .map_err(|e| refused("Failed", format!("cannot open resume lock: {e}")))?;

    loop {
        match flock::try_lock(&file, true) {
            Ok(true) => return Ok(ResumeLockGuard { file }),
            Ok(false) => {
                if Instant::now() >= deadline {
                    return Err(refused("Timeout", format!("timed out waiting for {label}")));
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                thread::sleep(Duration::from_millis(20).min(rem));
            }
            Err(err) => {
                return Err(refused("Failed", format!("resume lock error: {err}")));
            }
        }
    }
}

fn create_project(
    home: &Path,
    events: &mut Events<'_>,
    project: &ProjectRef,
    seed_dir: Option<&str>,
) -> Result<()> {
    let mut temp_dir: Option<PathBuf> = None;
    let folder = match seed_dir {
        Some(dir) => dir.to_owned(),
        None => {
            let tmp_root = paths::store_dir(home, project.store.as_str()).join(".resume-seed");
            let token = layerfs_home::record::token::random()?;
            let hex_tok = layerfs_protocol::sdk::hex(&token[..8]);
            let empty_dir = tmp_root.join(hex_tok);
            fs::create_dir_all(&empty_dir).map_err(|e| {
                refused(
                    "Failed",
                    format!("cannot prepare empty project seed directory: {e}"),
                )
            })?;
            temp_dir = Some(empty_dir.clone());
            empty_dir.display().to_string()
        }
    };
    let req = ProjectInit {
        project: project.clone(),
        folder,
        timeout: None,
    };
    let res = init(home, events, &req);
    if let Some(dir) = temp_dir {
        let _ = fs::remove_dir_all(&dir);
        if let Some(parent) = dir.parent() {
            let _ = fs::remove_dir(parent);
        }
    }
    res.map(|_| ())
}

fn rollback_mount(
    home: &Path,
    events: &mut Events<'_>,
    ws: &str,
    config: &ResumeConfig,
    mount_path: &str,
) {
    let req = UnmountRequest {
        ws: ws.to_owned(),
        discard: Some(true),
        force: Some(true),
        scope: None,
    };
    if unmount(home, events, &req).is_err() {
        let dir = paths::sandbox_dir(
            home,
            &layerfs_home::names::SandboxName::parse(config.sandbox_name())
                .unwrap_or_else(|_| layerfs_home::names::SandboxName::parse("host").unwrap()),
        );
        // Never kill a live shared daemon unconditionally: only reclaim when the daemon
        // is verified dead under the Sandbox discovery guard, and only clear disconnected mounts.
        let reclaimed = reclaim_if_daemon_gone(
            home,
            config.sandbox_name(),
            config.store.as_str(),
            &config.project,
            &dir,
        )
        .unwrap_or(false);
        let mount_path_obj = PathBuf::from(mount_path);
        if reclaimed || probe_mount_liveness(&mount_path_obj) == MountProbe::Disconnected {
            let _ = layerfs_sandbox::Daemon::clear_mounts(
                &[mount_path_obj],
                Some(&dir.join("workspaces")),
            );
        }
    }
}

fn store_params<'a>(
    config: &'a ResumeConfig,
    attach_machine: Option<&'a str>,
    deadline: Instant,
    allow_create: bool,
    allow_cred_update: bool,
) -> ResumeStoreParams<'a> {
    ResumeStoreParams {
        store: &config.store,
        url: &config.url,
        user: &config.user,
        worker_token: &config.worker_token,
        r2_secret_key: &config.r2_secret_key,
        attach_machine,
        allow_create,
        allow_cred_update,
        deadline,
    }
}

fn check_deadline(deadline: Instant, stage: &str) -> Result<()> {
    if Instant::now() >= deadline {
        return Err(refused(
            "Timeout",
            format!("workspace.resume exceeded timeout after `{stage}`"),
        ));
    }
    Ok(())
}

fn fnv1a_hex(input: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in input.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn elapsed_ms(started: Instant) -> i64 {
    i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX)
}
